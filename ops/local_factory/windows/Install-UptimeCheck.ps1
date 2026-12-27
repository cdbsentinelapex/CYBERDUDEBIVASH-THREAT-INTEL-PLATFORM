#Requires -Version 7.2
<#
.SYNOPSIS
  Uptime check of the live platform every 10 minutes, as the job CDB-Uptime-Check-V1. Feeds the public status and the SLA report.
.DESCRIPTION
  (no switch)     shows what would be installed. Changes nothing.
  -Apply          downloads the reviewed files, asks once for WORKER_ADMIN_SECRET, tests it, runs one real check, then adds the job.
  -NewCredential  with -Apply: asks for the credential again, for example after it was changed on Cloudflare.
  -Undo           removes the job and the stored credential. The log stays.
  It changes no other job and nothing on Cloudflare. Run it in an elevated PowerShell 7 window.
#>
[CmdletBinding()]
param(
    [switch]$Apply, [switch]$NewCredential, [switch]$Undo,
    [string]$Sha = '3f3a187f378ee543c763ef3580a43b2dca006d30',
    [string]$Ops = 'C:\CDB\ops',
    [string]$Python = 'C:\Program Files\CDB-APEX-Python314\python.exe',
    [string]$SourceDir = ''    # for the automated test
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($Apply -and $Undo) { throw 'Use -Apply or -Undo, not both' }
$Job = 'CDB-Uptime-Check-V1'
$Folder = Join-Path $Ops 'uptime-check'
$Script = Join-Path $Folder 'uptime_check.py'
$Credential = Join-Path $Folder 'credential.txt'
$Files = [ordered]@{    # git blob of each file at $Sha
    'ops/local_factory/uptime_check.py' = 'dfd38019d58c1727704581b2176770d5b0f517bd'
    'ops/local_factory/locking.py' = '4d88a4e3a83f62bd2a97c34f496cb373740465d9'
    'scripts/sla_heartbeat.py' = 'aa1e5fb5e79c2d78f67d122c57864c0fd41d8932'
    'scripts/cdb_safe_http.py' = '8dddcb3a449aae692acf36d2dce165c7fde03fba'
}
function Get-Job { Get-ScheduledTask -TaskName $Job -ErrorAction SilentlyContinue }

if ($Undo) {
    if (Get-Job) { Unregister-ScheduledTask -TaskName $Job -Confirm:$false }
    if (Test-Path -LiteralPath $Credential) { Remove-Item -LiteralPath $Credential }
    if (Get-Job) { throw 'The job could not be removed' }
    Write-Host "UNDONE. The job and the stored credential are removed. The log stays in $Folder"
    return
}

Write-Host "Job ${Job}: $(if (Get-Job) { 'installed, its files are updated' } else { 'new, every 10 minutes, also when signed out' })"
Write-Host "Credential: $(if ((Test-Path -LiteralPath $Credential) -and -not $NewCredential) { 'stored' } else { 'WORKER_ADMIN_SECRET is asked during -Apply' })"
if (-not $Apply) { Write-Host 'PLAN ONLY. Nothing was changed.'; return }

$Me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($Me).IsInRole('Administrators')) { throw 'NOTHING CHANGED: open PowerShell 7 with "Run as administrator"' }
if (-not (Test-Path -LiteralPath $Python)) { throw 'NOTHING CHANGED: the factory Python was not found' }

# 1. Download everything and check it before anything changes.
$Fetch = @'
import hashlib, pathlib, sys, urllib.request
base, out = sys.argv[1], pathlib.Path(sys.argv[2])
out.mkdir(parents=True)
for path, want in (a.split("=") for a in sys.argv[3:]):
    body = urllib.request.urlopen(urllib.request.Request(base + path, headers={"User-Agent": "cdb-uptime-install/1"}), timeout=60).read()
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != want:
        sys.exit("not the reviewed file: " + path)
    compile(body, path, "exec")
    (out / path.rsplit("/", 1)[1]).write_bytes(body)
'@
$Base = if ($SourceDir) { ([uri]"file://$SourceDir/").AbsoluteUri } else { "https://raw.githubusercontent.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM/$Sha/" }
$New = Join-Path ([IO.Path]::GetTempPath()) "cdb-uptime-$([guid]::NewGuid().ToString('n'))"
& $Python -I -c $Fetch $Base $New @($Files.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
if ($LASTEXITCODE -ne 0) { throw 'NOTHING CHANGED: the files could not be downloaded or are not the reviewed ones' }

# 2. A folder that only this account, administrators and Windows can open.
New-Item -ItemType Directory -Force -Path $Folder | Out-Null
icacls.exe $Folder /inheritance:r /grant:r "*$($Me.User.Value):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'STOPPED: the folder could not be protected. No job was added' }
Copy-Item -Path (Join-Path $New '*.py') -Destination $Folder -Force

# 3. Credential and one real check, before the job exists.
if ($NewCredential -or -not (Test-Path -LiteralPath $Credential)) {
    & $Python -I -B $Script setup --home $Folder
    if ($LASTEXITCODE -ne 0) { throw 'NOT INSTALLED: the credential was not accepted. No job was added or changed' }
}
& $Python -I -B $Script tick --home $Folder
if ($LASTEXITCODE -ne 0) { throw 'NOT INSTALLED: the first check did not work. No job was added or changed' }

# 4. The job. S4U: runs signed out too, and no password is stored.
$Task = @{
    TaskName  = $Job
    Action    = New-ScheduledTaskAction -Execute $Python -Argument "-I -B `"$Script`" tick --home `"$Folder`"" -WorkingDirectory $Folder
    Trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddMinutes(4) -RepetitionInterval (New-TimeSpan -Minutes 10)
    Settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Principal = New-ScheduledTaskPrincipal -UserId $Me.Name -LogonType S4U -RunLevel Limited
}
Register-ScheduledTask @Task -Force | Out-Null
$Start = Get-Date
Start-ScheduledTask -TaskName $Job
do { Start-Sleep -Seconds 2; $State = "$((Get-Job).State)"; $Info = Get-Job | Get-ScheduledTaskInfo } until (($State -ne 'Running' -and $Info.LastTaskResult -notin 267009, 267011) -or ((Get-Date) - $Start).TotalSeconds -gt 180)
if ($Info.LastTaskResult -ne 0) { throw "INSTALLED, BUT THE JOB FAILED with code $($Info.LastTaskResult). Send this output, or run -Undo" }
& $Python -I -B $Script confirm --home $Folder
Write-Host 'APPLIED. The uptime check runs every 10 minutes while this computer is on. To go back: run this script with -Undo'
