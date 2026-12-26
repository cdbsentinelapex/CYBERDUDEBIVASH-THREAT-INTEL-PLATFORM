"""The health check must stay read-only, keep private values out of its report and find the planted faults."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "ops/local_factory/windows/Get-CdbFactoryHealth.ps1"
PWSH = os.environ.get("CDB_PWSH") or shutil.which("pwsh")
needs_pwsh = pytest.mark.skipif(not PWSH, reason="PowerShell 7 is not installed")

OWN = {"Say", "Find", "Section", "Protect", "Ago", "Events", "Reg", "Minutes"}
READ = {"Get-Date", "Get-WinEvent", "Get-ItemProperty", "Get-CimInstance", "Get-HotFix", "Get-ScheduledTask",
        "Get-ScheduledTaskInfo", "Get-Content", "Get-MpComputerStatus", "Get-MpThreatDetection", "Get-NetFirewallProfile",
        "Get-TlsCipherSuite", "Get-ChildItem", "Get-Service", "Test-Path", "Join-Path", "Invoke-WebRequest", "Write-Host",
        "Where-Object", "ForEach-Object", "Select-Object", "Select-String", "Sort-Object", "Group-Object", "Measure-Object"}
NATIVE = {"powercfg.exe": 1, "python": 2, "node": 1, "git": 3}

LIST = r"""$e=$null;$a=[Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$null,[ref]$e);if($e){$e;exit 3}
$a.FindAll({$args[0] -is [Management.Automation.Language.CommandAst]},$true)|%{"$($_.InvocationOperator)`t$($_.GetCommandName())`t$($_.Extent.Text.Split("`n")[0])"}"""

STUBS = r"""
function Get-CimInstance { param($ClassName, $Filter, $Namespace)
  switch ($ClassName) {
    Win32_OperatingSystem { [pscustomobject]@{Caption='Windows 11';BuildNumber='1';LastBootUpTime=(Get-Date).AddHours(-30);TotalVisibleMemorySize=16MB;FreePhysicalMemory=8MB} }
    Win32_Processor { [pscustomobject]@{LoadPercentage=7} }
    Win32_Battery { [pscustomobject]@{} }
    Win32_LogicalDisk { [pscustomobject]@{DeviceID='C:';Size=100GB;FreeSpace=10GB} }
    Win32_EncryptableVolume { [pscustomobject]@{DriveLetter='C:';ProtectionStatus=0} } } }
function powercfg.exe { if ("$args" -match 'HIBERNATE') { 'AC: 0x00000000'; 'DC: 0x00000000' } elseif ("$args" -match 'LID') { 'AC: 0x00000001'; 'DC: 0x00000001' } else { 'Min: 0x00000000'; 'AC: 0x00000708'; 'DC: 0x0000012c' } }
function Get-WinEvent { [CmdletBinding()] param($FilterHashtable, $MaxEvents)
  if ($FilterHashtable.LogName -match 'CodeIntegrity') { [pscustomobject]@{Id=3077;Message="process (x\pwsh.exe) attempted to load`n \Device\Vol3\a b\esbuild.exe that did not meet"} }
  elseif ($FilterHashtable.Id -contains 41) { [pscustomobject]@{Id=41;TimeCreated=Get-Date} }
  elseif ($FilterHashtable.Id -contains 1000) { [pscustomobject]@{Id=1000;Properties=@([pscustomobject]@{Value='python.exe'})} }
  else { $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new([Exception]::new('none'),'NoMatchingEventsFound','ObjectNotFound',$null)) } }
function Get-HotFix { [pscustomobject]@{HotFixID='KB1';InstalledOn=(Get-Date).AddDays(-60)} }
function Job($n,$s,$logon,$file,$min,$arg='') { $c=[pscustomobject]@{CimClassName='MSFT_TaskTimeTrigger'}
  [pscustomobject]@{TaskName=$n;State=$s;Principal=[pscustomobject]@{LogonType=$logon;RunLevel='Highest'};Triggers=@([pscustomobject]@{CimClass=$c;Repetition=[pscustomobject]@{Interval="PT${min}M"}})
   Settings=[pscustomobject]@{StartWhenAvailable=$true;WakeToRun=$false;DisallowStartIfOnBatteries=$false;ExecutionTimeLimit='PT1H';RestartCount=0};Actions=@([pscustomobject]@{Execute='pwsh.exe';Arguments="-WorkingDirectory C:\CDB -File `"$file`" -Token private-value-1 $arg"})} }
function Get-ScheduledTask { Job 'CDB-Good' 'Ready' 'Password' 'C:\CDB\a.ps1' 45; Job 'CDB-Late' 'Ready' 'Interactive' 'C:\CDB\a.ps1' 5; Job 'CDB-Off' 'Disabled' 'Password' 'C:\gone\b.ps1' 5; Job 'SENTINEL-Bad' 'Ready' 'Password' 'C:\gone\c d.py' 45; Job 'Other' 'Ready' 'Password' 'C:\x.ps1' 5 }
function Get-ScheduledTaskInfo { param([Parameter(ValueFromPipeline)]$T) process { [pscustomobject]@{LastRunTime=(Get-Date).AddMinutes(-40);LastTaskResult=$(if($T.TaskName -eq 'SENTINEL-Bad'){2147946720}else{0});NumberOfMissedRuns=0;NextRunTime=Get-Date} } }
function Get-ItemProperty { param($Path) if ($Path -match 'CI.Policy') { [pscustomobject]@{VerifiedAndReputablePolicyState=1} } }
function Test-Path { param($Path, $LiteralPath) "$Path$LiteralPath" -notmatch 'gone|RebootPending|00010002' }
function Get-MpComputerStatus { [pscustomobject]@{RealTimeProtectionEnabled=$true;IsTamperProtected=$true;AntivirusSignatureAge=0} }
function Get-MpThreatDetection { }
function Get-NetFirewallProfile { [pscustomobject]@{Name='Public';Enabled='True'} }
function Get-TlsCipherSuite { [pscustomobject]@{Name='TLS_AES_256_GCM_SHA384'} }
function Get-Service { [pscustomobject]@{Status='Running';StartType='Automatic'} }
function Invoke-WebRequest { throw 'handshake failed for person@example.com at 10.1.2.3' }
function python { if ("$args" -match 'time.time') { '2' } elseif ("$args" -match '--version') { 'Python 3' } else { '200' } }
function node { if ("$args" -match '--version') { 'v24' } else { '200' } }
$env:SystemDrive='C:'; $env:USERNAME='Someone'; $env:COMPUTERNAME='HOSTPC'
"""


@needs_pwsh
def test_only_reviewed_commands(tmp_path):
    (tmp_path / "list.ps1").write_text(LIST)
    out = subprocess.run([PWSH, "-NoProfile", "-File", tmp_path / "list.ps1", SCRIPT], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stdout
    native, writes = {}, []
    for line in out.stdout.splitlines():
        operator, name, text = line.split("\t", 2)
        if name in OWN | READ:
            continue
        if name == "Set-Content":
            writes.append(text)
        elif name in NATIVE:
            native[name] = native.get(name, 0) + 1
        else:
            assert (operator, text) in {("Dot", ". $SectionBody"), ("Ampersand", "& $Show $Hex[0]"), ("Ampersand", "& $Show $Hex[1]"), ("Ampersand", "& $Tool --version 2>&1")}, line
    assert native == NATIVE and writes == ["Set-Content -LiteralPath $Report -Value $Text -Encoding utf8"]


def test_no_writing_through_dotnet_or_git():
    text = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"::(Write|Append|Delete|Move|Copy|Create|Set)\w*\(|SetEnvironmentVariable|\.(Delete|MoveTo|CopyTo|Kill)\(|-Method|-Body|-OutFile|Invoke-Expression", text)
    assert set(re.findall(r"--no-optional-locks (\S+)", text)) == {"rev-parse", "status"} and text.count("git -C") == 3
    assert "powercfg.exe /qh " in text


@needs_pwsh
def test_finds_the_planted_faults_and_hides_private_values(tmp_path):
    log = tmp_path / "root/ops/logs"
    log.mkdir(parents=True)
    (tmp_path / "root/ops/backups/feed/one").mkdir(parents=True)
    run = tmp_path / "run.ps1"
    run.write_text(STUBS + f"""
$t=(Get-Date).ToUniversalTime();$f="yyyy-MM-ddTHH:mm:ssZ"
Set-Content -LiteralPath (Join-Path '{tmp_path}/root' 'ops\\logs\\p0_autopilot.log') -Value @("[$($t.AddHours(-9).ToString($f))] DONE count=1","[$($t.AddHours(-3).AddMinutes(-1).ToString($f))] FATAL token=private-value-2 -ApiKey private-value-3 Bearer private-value-4 for Someone on HOSTPC","[$($t.AddHours(-1).ToString($f))] DONE count=1")
& '{SCRIPT}' -Root '{tmp_path}/root' -Repo '{SCRIPT.parents[3]}' -ReportDir '{tmp_path}'""")
    out = subprocess.run([PWSH, "-NoProfile", "-File", run], capture_output=True, text=True, timeout=90)
    assert out.returncode == 0 and "HEALTH CHECK DONE. Nothing was changed." in out.stdout, out.stdout + out.stderr
    text = next(tmp_path.glob("factory-health-*.txt")).read_text(encoding="utf-8")
    for want in ("[CRITICAL] Sleep after 30 min", "[WARN] Closing the lid while plugged in makes the computer sleep", "[WARN] 1 stop(s) without", "python.exe crashed 1", "No Windows update in the last 45",
                 "[CRITICAL] SENTINEL-Bad uses a file that is not there: C:\\gone\\c d.py", "SENTINEL-Bad ended with code 2147946720 (0x800710E0)",
                 "[CRITICAL] CDB-Late should run every 5 min", "[WARN] CDB-Late stops when you sign out", "[INFO] CDB-Off is switched off",
                 "[INFO] Several jobs use a.ps1: CDB-Good, CDB-Late", "[CRITICAL] 1 time(s) with more than 6 h", "[WARN] 1 publisher run(s) ended with FATAL",
                 "esbuild.exe", "[WARN] Secure connections made by Windows itself fail", "[CRITICAL] The alert channel is not set up", "not encrypted", "less than 15 % free"):
        assert want in text, want + "\n" + text
    assert "sign-in=Password rights=Highest" in text and text.count("NOT CHECKED") == 1  # Rights: Windows only
    assert "CDB-Good" in text and not re.search(r"\] CDB-Good", text) and "Other |" not in text
    for hidden in ("private-value", "Someone", "HOSTPC", "person@example.com", "10.1.2.3"):
        assert hidden not in text + out.stdout
