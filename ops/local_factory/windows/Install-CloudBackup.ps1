#Requires -Version 7.2
<#
.SYNOPSIS
  Encrypted backup every Sunday, as the job CDB-Cloud-Backup-V1. See ops/local_factory/cloud_backup.py for what it contains.
.DESCRIPTION
  (no switch)  shows what would be installed and which places for the second copy it sees. Changes nothing.
  -Apply -CopyTo <folder>  downloads the reviewed files, shows a recovery code once, makes one real backup, then adds the job.
  -Undo        removes the job. The backups and the stored recovery code stay.
  -CopyTo must be off this computer: a USB disk, or a folder that Google Drive or OneDrive syncs. The files there are encrypted.
  It only reads from Cloudflare and changes no other job. Run it in an elevated PowerShell 7 window.
#>
[CmdletBinding()]
param(
    [switch]$Apply, [switch]$Undo, [string]$CopyTo = '',
    [string]$Sha = '992a998a178165347ecba12cacb563576815a096',
    [string]$Ops = 'C:\CDB\ops',
    [string]$Python = 'C:\Program Files\CDB-APEX-Python314\python.exe',
    [string]$SourceDir = ''    # for the automated test
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($Apply -and $Undo) { throw 'Use -Apply or -Undo, not both' }
$Job = 'CDB-Cloud-Backup-V1'
$Folder = Join-Path $Ops 'cloud-backup'
$Script = Join-Path $Folder 'cloud_backup.py'
$Files = [ordered]@{    # git blob of each file at $Sha
    'ops/local_factory/cloud_backup.py' = '574667b4cf6110abe1df1662bb4ae95d382ddfc5'
    'ops/local_factory/uptime_check.py' = 'dfd38019d58c1727704581b2176770d5b0f517bd'
    'ops/local_factory/locking.py' = '4d88a4e3a83f62bd2a97c34f496cb373740465d9'
    'scripts/sla_heartbeat.py' = 'aa1e5fb5e79c2d78f67d122c57864c0fd41d8932'
    'scripts/cdb_safe_http.py' = '8dddcb3a449aae692acf36d2dce165c7fde03fba'
}
function Get-Job { Get-ScheduledTask -TaskName $Job -ErrorAction SilentlyContinue }

if ($Undo) {
    if (Get-Job) { Unregister-ScheduledTask -TaskName $Job -Confirm:$false }
    if (Get-Job) { throw 'The job could not be removed' }
    Write-Host "UNDONE. The job is removed. The backups and the recovery code stay in $Folder"
    return
}

$Config = Join-Path $Folder 'config.json'
if (-not $CopyTo -and (Test-Path -LiteralPath $Config)) { $CopyTo = (Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json).copy_to }
Write-Host "Job ${Job}: $(if (Get-Job) { 'installed, its files are updated' } else { 'new, Sundays at 09:47, or at the next start of this computer' })"
Write-Host "Second copy: $(if ($CopyTo) { $CopyTo } else { 'not chosen yet' })"
if (-not $Apply) {
    if (-not $CopyTo) {
        $Places = @(try { Get-Volume | Where-Object { $_.DriveLetter -and "$($_.DriveType)" -eq 'Removable' } | ForEach-Object { "$($_.DriveLetter):\  (USB)" } } catch { })
        $Places += @("$HOME\My Drive", 'G:\My Drive', $env:OneDrive) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
        Write-Host $(if ($Places) { "Places seen: $($Places -join ' | ')" } else { 'Places seen: none. Connect a USB disk or install Google Drive for desktop' })
    }
    Write-Host 'PLAN ONLY. Nothing was changed.'; return
}
if (-not $CopyTo) { throw 'NOTHING CHANGED: add -CopyTo with a folder on a USB disk or in Google Drive or OneDrive' }
if (-not (Test-Path -LiteralPath $CopyTo -PathType Container)) { throw 'NOTHING CHANGED: the folder for the second copy does not exist' }
$CopyTo = (Resolve-Path -LiteralPath $CopyTo).ProviderPath
if ($CopyTo.StartsWith((Split-Path -Parent $Ops), [StringComparison]::OrdinalIgnoreCase)) { throw 'NOTHING CHANGED: the second copy must be outside the automation folder' }
if ($IsWindows -and $CopyTo.StartsWith($env:SystemDrive, [StringComparison]::OrdinalIgnoreCase)) { Write-Host 'NOTE: this folder is on the same disk. It protects you only if Google Drive or OneDrive really syncs it' }

$Me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($Me).IsInRole('Administrators')) { throw 'NOTHING CHANGED: open PowerShell 7 with "Run as administrator"' }
if (-not (Test-Path -LiteralPath $Python)) { throw 'NOTHING CHANGED: the factory Python was not found' }

# 1. Download everything and check it before anything changes.
$Fetch = @'
import hashlib, pathlib, sys, urllib.request
base, out = sys.argv[1], pathlib.Path(sys.argv[2])
out.mkdir(parents=True)
for path, want in (a.split("=") for a in sys.argv[3:]):
    body = urllib.request.urlopen(urllib.request.Request(base + path, headers={"User-Agent": "cdb-backup-install/1"}), timeout=60).read()
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != want:
        sys.exit("not the reviewed file: " + path)
    compile(body, path, "exec")
    (out / path.rsplit("/", 1)[1]).write_bytes(body)
'@
$Base = if ($SourceDir) { ([uri]"file://$SourceDir/").AbsoluteUri } else { "https://raw.githubusercontent.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM/$Sha/" }
$New = Join-Path ([IO.Path]::GetTempPath()) "cdb-backup-$([guid]::NewGuid().ToString('n'))"
& $Python -I -c $Fetch $Base $New @($Files.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
if ($LASTEXITCODE -ne 0) { throw 'NOTHING CHANGED: the files could not be downloaded or are not the reviewed ones' }

# 2. A folder that only this account, administrators and Windows can open.
New-Item -ItemType Directory -Force -Path $Folder | Out-Null
icacls.exe $Folder /inheritance:r /grant:r "*$($Me.User.Value):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'STOPPED: the folder could not be protected. No job was added' }
Copy-Item -Path (Join-Path $New '*.py') -Destination $Folder -Force

# 3. Recovery code and one real backup, before the job exists.
& $Python -I -B $Script setup --home $Folder --copy-to $CopyTo
if ($LASTEXITCODE -ne 0) { throw 'NOT INSTALLED: the setup was not completed. No job was added or changed' }
Write-Host 'Making the first backup (a few minutes)'
& $Python -I -B $Script run --home $Folder
if ($LASTEXITCODE -ne 0) { throw 'NOT INSTALLED: the first backup did not work. No job was added or changed' }
& $Python -I -B $Script verify --home $Folder
if ($LASTEXITCODE -ne 0) { throw 'NOT INSTALLED: the second copy could not be opened. No job was added or changed' }

# 4. The job. S4U: runs signed out too, and no password is stored.
$Task = @{
    TaskName  = $Job
    Action    = New-ScheduledTaskAction -Execute $Python -Argument "-I -B `"$Script`" run --home `"$Folder`"" -WorkingDirectory $Folder
    Trigger   = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At '09:47'
    Settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Principal = New-ScheduledTaskPrincipal -UserId $Me.Name -LogonType S4U -RunLevel Limited
}
Register-ScheduledTask @Task -Force | Out-Null
$Start = Get-Date
Start-ScheduledTask -TaskName $Job
do { Start-Sleep -Seconds 2; $State = "$((Get-Job).State)"; $Info = Get-Job | Get-ScheduledTaskInfo } until (($State -ne 'Running' -and $Info.LastTaskResult -notin 267009, 267011) -or ((Get-Date) - $Start).TotalSeconds -gt 900)
if ($Info.LastTaskResult -eq 3) { throw 'INSTALLED, BUT THE JOB CANNOT REACH THE PLACE FOR THE SECOND COPY while it runs in the background. Use another folder for -CopyTo' }
if ($Info.LastTaskResult -ne 0) { throw "INSTALLED, BUT THE JOB FAILED with code $($Info.LastTaskResult). Send this output, or run -Undo" }
Write-Host 'APPLIED. A backup is made every Sunday. To go back: run this script with -Undo'
