"""Repair-CdbFactory.ps1 against stand-ins for the Windows commands: plan changes nothing, apply works, undo is exact."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "ops/local_factory/windows/Repair-CdbFactory.ps1"
PWSH = os.environ.get("CDB_PWSH") or shutil.which("pwsh")

STUBS = r"""
$global:F = '@DIR@/state.json'
function Load { Get-Content $global:F -Raw | ConvertFrom-Json -AsHashtable }
function Save($s) { $s | ConvertTo-Json | Set-Content $global:F }
function powercfg.exe { $s = Load; $s.calls += "powercfg $args"
  if ($args[0] -eq '/setacvalueindex') { $s.lid = [long]$args[4] } elseif ($args[0] -eq '/setdcvalueindex') { $s.battery = [long]$args[4] }
  Save $s
  if ($args[0] -eq '/qh') { if ($args[3] -eq 'LIDACTION') { 'AC: 0x{0:x8}' -f $s.lid; 'DC: 0x00000001' } else { 'Min: 0x00000000'; 'AC: 0x00000000'; 'DC: 0x{0:x8}' -f $s.battery } } }
function icacls.exe { $s = Load; $s.calls += "icacls $args"; Save $s; $global:LASTEXITCODE = 0 }
function Get-ScheduledTask { param($TaskName, $ErrorAction) if ((Load).job) { [pscustomobject]@{TaskName=$TaskName;State='Ready'} } }
function Get-ScheduledTaskInfo { param([Parameter(ValueFromPipeline)]$T) process { [pscustomobject]@{LastTaskResult=(Load).result} } }
function Register-ScheduledTask { param($TaskName, $Action, $Trigger, $Settings, $Principal, [switch]$Force) $s = Load; $s.job = "$TaskName|$Action|$Principal"; Save $s }
function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName) $s = Load; $s.job = $null; Save $s }
function Start-ScheduledTask { param($TaskName) }
function Start-Sleep { param($Seconds) }
function New-ScheduledTaskAction { param($Execute, $Argument, $WorkingDirectory) "$Execute $Argument" }
function New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval) 'trigger' }
function New-ScheduledTaskSettingsSet { param([switch]$StartWhenAvailable, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, $MultipleInstances, $ExecutionTimeLimit) 'settings' }
function New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) "$LogonType $RunLevel" }
function Get-WinEvent { param($FilterHashtable, $MaxEvents) [pscustomobject]@{Id=42;TimeCreated=Get-Date;Message="The system is entering sleep.`n`nSleep Reason: Button or Lid"} }
"""


def test_pins_and_scope():
    text = SCRIPT.read_text(encoding="utf-8")
    pins = dict(re.findall(r"^    '(\w+\.py)' = '([0-9a-f]{40})'", text, re.M))
    assert len(pins) == 8
    for name, blob in pins.items():
        assert subprocess.check_output(["git", "hash-object", ROOT / "ops/local_factory" / name], text=True).strip() == blob, name
    sha = re.search(r"\$Sha = '([0-9a-f]{40})'", text)[1]
    if subprocess.run(["git", "cat-file", "-e", sha], cwd=ROOT, capture_output=True).returncode == 0:
        for name, blob in pins.items():
            assert subprocess.check_output(["git", "rev-parse", f"{sha}:ops/local_factory/{name}"], cwd=ROOT, text=True).strip() == blob
    assert not re.search(r"Set-MpPreference|Set-ItemProperty|New-ItemProperty|Disable-ScheduledTask|Set-ScheduledTask\b|p0_autopilot", text)
    assert set(re.findall(r"^\$Job = (.*)$", text, re.M)) == {"'CDB-Factory-Watch-V1'"}


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 is not installed")
def test_plan_apply_undo(tmp_path):
    state, ops = tmp_path / "state.json", tmp_path / "ops"
    first = {"lid": 1, "battery": 600, "job": None, "result": 0, "calls": []}
    state.write_text(json.dumps(first))
    # Windows-only identity check: replaced for this run, everything else is the real script
    text = SCRIPT.read_text(encoding="utf-8")
    for old, new in (("[Security.Principal.WindowsIdentity]::GetCurrent()", "[pscustomobject]@{Name='me';User=@{Value='S-1-5-21-1'}}"),
                     ("[Security.Principal.WindowsPrincipal]::new($Me).IsInRole('Administrators')", "$true")):
        assert text.count(old) == 1
        text = text.replace(old, new)
    (tmp_path / "repair.ps1").write_text(text)
    python = tmp_path / "python"   # the real Python for the download check, a stand-in for the watcher itself
    python.write_text(f"""#!/bin/sh
case "$*" in *" setup "*"--by mail"*) echo '{{}}' > '{ops}/factory-watch/phone.json'; echo PHONE CONNECTED;; *" tick "*) echo TICK DONE; exit $(cat '{tmp_path}/tick');; *) exec python3 "$@";; esac""")
    python.chmod(0o755)
    (tmp_path / "tick").write_text("0")

    def run(*args):
        (tmp_path / "run.ps1").write_text(STUBS.replace("@DIR@", str(tmp_path)) + f"& '{tmp_path}/repair.ps1' -Ops '{ops}' -Python '{python}' -SourceDir '{ROOT}/ops/local_factory' {' '.join(args)}")
        out = subprocess.run([PWSH, "-NoProfile", "-File", tmp_path / "run.ps1"], capture_output=True, text=True, timeout=60)
        return out.returncode, out.stdout + out.stderr, json.loads(state.read_text())

    code, out, now = run()
    assert code == 0 and "PLAN ONLY. Nothing was changed." in out and "sleep -> do nothing" in out and "10 min -> 120 min" in out and "Button or Lid" in out
    assert {**now, "calls": []} == first and all(c.startswith("powercfg /qh") for c in now["calls"]) and not ops.exists()

    (tmp_path / "tick").write_text("1")
    code, out, now = run("-Apply")
    assert code != 0 and "ALERTS NOT INSTALLED" in out and (now["lid"], now["battery"], now["job"]) == (0, 7200, None)

    (tmp_path / "tick").write_text("0")
    code, out, now = run("-Apply")
    assert code == 0 and "APPLIED." in out, out
    assert (now["lid"], now["battery"]) == (0, 7200) and now["job"].startswith("CDB-Factory-Watch-V1|") and now["job"].endswith("S4U Highest")
    assert any(c.startswith("icacls") and "/inheritance:r" in c for c in now["calls"])
    assert len(list((ops / "factory-watch/local_factory").glob("*.py"))) == 8
    assert run("-Apply")[0] == 0   # again: keeps the first values

    code, out, now = run("-Undo")
    assert code == 0 and "UNDONE." in out and (now["lid"], now["battery"], now["job"]) == (1, 600, None)
    assert run("-Undo")[0] != 0
