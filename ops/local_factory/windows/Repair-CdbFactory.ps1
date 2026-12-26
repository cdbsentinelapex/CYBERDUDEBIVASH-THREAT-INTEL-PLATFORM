#Requires -Version 7.2
<#
.SYNOPSIS
  Repair package 1 for the local automation computer: stay awake while plugged in, and phone alerts.
.DESCRIPTION
  (no switch)  shows what would change, why the computer slept, and the cipher policy. Changes nothing.
  -Apply       closing the lid while plugged in does nothing; on battery the computer sleeps after 2 hours;
               installs the watcher (factory_watch.py) as the job CDB-Factory-Watch-V1, after connecting the phone.
               Alerts go by email (Gmail with an app password), or with -Alerts Telegram through a Telegram bot.
               The power settings come first, so they stay even when the alerts cannot be connected.
  -Undo        puts the two power settings back and removes that job. Its folder stays.
  It changes no other job, no publisher file and no security setting. Run it in an elevated PowerShell 7 window.
#>
[CmdletBinding()]
param(
    [switch]$Apply, [switch]$Undo,
    [ValidateSet('Mail', 'Telegram')][string]$Alerts = 'Mail',
    [string]$Sha = '0435c7b6bd35b15823c22cdd941ab20d09d62e76',
    [string]$Ops = 'C:\CDB\ops',
    [string]$Python = 'C:\Program Files\CDB-APEX-Python314\python.exe',
    [string]$SourceDir = ''    # for the automated test
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($Apply -and $Undo) { throw 'Use -Apply or -Undo, not both' }
$Job = 'CDB-Factory-Watch-V1'
$Watch = Join-Path $Ops 'factory-watch'
$Script = Join-Path $Watch 'local_factory/factory_watch.py'
$Before = Join-Path $Watch 'before.json'
$Files = [ordered]@{    # git blob of each file at $Sha
    'factory_watch.py' = 'e986e29c8e502f9c05852a2a2dee9dd0e14b9096'
    'alerts.py' = '3acc5951ebca2d4467c3ccd364f77f9f83cc5fc3'
    'health.py' = '169102a68316e4595bb257fd8093c9e4a1189ed9'
    'locking.py' = '4d88a4e3a83f62bd2a97c34f496cb373740465d9'
    'procs.py' = '447c03ded4d4a6e91846eb6e3bae9203d330eaeb'
    'redact.py' = 'ca8e80e5936b07378c6ae1524558147fa203db07'
    'store.py' = '8aae4fce0acee4dce648393866a20f73f0532fec'
    'winsched.py' = 'ff2f558ba45d2c3cbe30cf426e11eedf0f607449'
}
$Power = @(
    @{ Key = 'lid'; Sub = 'SUB_BUTTONS'; Name = 'LIDACTION'; Set = '/setacvalueindex'; Index = 0; New = 0; Text = 'Closing the lid while plugged in' }
    @{ Key = 'battery'; Sub = 'SUB_SLEEP'; Name = 'STANDBYIDLE'; Set = '/setdcvalueindex'; Index = 1; New = 7200; Text = 'Sleep on battery after' }
)

function Get-Power($Item) {
    $Hex = @(powercfg.exe /qh SCHEME_CURRENT $Item.Sub $Item.Name | Select-String '0x[0-9a-fA-F]{8}\s*$' | ForEach-Object { [Convert]::ToInt64($_.Matches[0].Value.Trim(), 16) }) | Select-Object -Last 2
    if (@($Hex).Count -ne 2) { throw "The power setting $($Item.Name) could not be read" }
    $Hex[$Item.Index]
}
function Set-Power($Item, [long]$Value) {
    powercfg.exe $Item.Set SCHEME_CURRENT $Item.Sub $Item.Name $Value | Out-Null
    powercfg.exe /setactive SCHEME_CURRENT | Out-Null
    if ((Get-Power $Item) -ne $Value) { throw "The power setting $($Item.Name) could not be changed" }
}
function Show-Power($Item, $Value) { if ($Item.Key -eq 'lid') { ('do nothing', 'sleep', 'hibernate', 'shut down')[$Value] } elseif ($Value) { "$($Value / 60) min" } else { 'never' } }
function Get-Job { Get-ScheduledTask -TaskName $Job -ErrorAction SilentlyContinue }

if ($Undo) {
    if (-not (Test-Path -LiteralPath $Before)) { throw 'NOTHING TO UNDO: this package was not applied here' }
    $Old = Get-Content -LiteralPath $Before -Raw | ConvertFrom-Json
    if (Get-Job) { Unregister-ScheduledTask -TaskName $Job -Confirm:$false }
    foreach ($Item in $Power) {
        if ((Get-Power $Item) -eq $Item.New) { Set-Power $Item $Old.($Item.Key) } else { Write-Host "$($Item.Text): changed since then, left alone" }
        Write-Host "$($Item.Text): $(Show-Power $Item (Get-Power $Item))"
    }
    Remove-Item -LiteralPath $Before
    Write-Host 'UNDONE. The watcher job is removed and the power settings are as before.'
    return
}

Write-Host '== What changes =='
foreach ($Item in $Power) { Write-Host "$($Item.Text): $(Show-Power $Item (Get-Power $Item)) -> $(Show-Power $Item $Item.New)" }
Write-Host "Watcher job ${Job}: $(if (Get-Job) { 'installed, its files are updated' } else { 'new, every 10 minutes, also when signed out' })"
Write-Host "Phone: $(if (Test-Path -LiteralPath (Join-Path $Watch 'phone.json')) { 'connected' } else { "asks for your $(if ($Alerts -eq 'Mail') { 'Gmail address and an app password' } else { 'Telegram bot token' }) during -Apply" })"

if (-not $Apply) {
    Write-Host ''
    Write-Host '== Why the computer slept, last 7 days =='
    foreach ($Query in @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41, 42 }, @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Power-Troubleshooter'; Id = 1 }) {
        try { $Events = @(Get-WinEvent -FilterHashtable ($Query + @{ StartTime = (Get-Date).AddDays(-7) }) -MaxEvents 40) } catch { $Events = @(); Write-Host "none found: $($Query.ProviderName)" }
        foreach ($Event in $Events) { Write-Host "$($Event.TimeCreated.ToString('s')) [$($Event.Id)] $((($Event.Message -replace '\s+', ' ').Trim()))" }
    }
    Write-Host ''
    Write-Host '== Cipher policy (for a later repair) =='
    $Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
    if (Test-Path -LiteralPath $Key) {
        $Item = Get-Item -LiteralPath $Key
        foreach ($Name in $Item.GetValueNames()) { Write-Host "$Name ($($Item.GetValueKind($Name))): $(@($Item.GetValue($Name)) -join ' | ')" }
    } else { Write-Host 'not set' }
    Write-Host ''
    Write-Host 'PLAN ONLY. Nothing was changed.'
    return
}

$Me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($Me).IsInRole('Administrators')) { throw 'NOTHING CHANGED: open PowerShell 7 with "Run as administrator"' }
if (-not (Test-Path -LiteralPath $Python)) { throw 'NOTHING CHANGED: the factory Python was not found' }

# 1. Download everything and check it before anything changes.
$Fetch = @'
import hashlib, pathlib, sys, urllib.request
base, out = sys.argv[1], pathlib.Path(sys.argv[2])
out.mkdir(parents=True)
for name, want in (a.split("=") for a in sys.argv[3:]):
    body = urllib.request.urlopen(urllib.request.Request(base + name, headers={"User-Agent": "cdb-factory-repair/1"}), timeout=60).read()
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != want:
        sys.exit("not the reviewed file: " + name)
    compile(body, name, "exec")
    (out / name).write_bytes(body)
'@
$Base = if ($SourceDir) { ([uri]"file://$SourceDir/").AbsoluteUri } else { "https://raw.githubusercontent.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM/$Sha/ops/local_factory/" }
$New = Join-Path ([IO.Path]::GetTempPath()) "cdb-watch-$([guid]::NewGuid().ToString('n'))"
& $Python -I -c $Fetch $Base $New @($Files.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
if ($LASTEXITCODE -ne 0) { throw 'NOTHING CHANGED: the watcher files could not be downloaded or are not the reviewed ones' }

# 2. A folder that only this account, administrators and Windows can open: it holds the alert password and code that runs with full rights.
New-Item -ItemType Directory -Force -Path (Join-Path $Watch 'local_factory') | Out-Null
icacls.exe $Watch /inheritance:r /grant:r "*$($Me.User.Value):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'STOPPED: the watcher folder could not be protected. No setting was changed' }
Copy-Item -Path (Join-Path $New '*.py') -Destination (Join-Path $Watch 'local_factory') -Force

# 3. Settings. The first values are kept for -Undo.
if (-not (Test-Path -LiteralPath $Before)) {
    $Old = @{}; foreach ($Item in $Power) { $Old[$Item.Key] = Get-Power $Item }
    $Old | ConvertTo-Json | Set-Content -LiteralPath $Before -Encoding utf8
}
foreach ($Item in $Power) { Set-Power $Item $Item.New }
foreach ($Item in $Power) { Write-Host "$($Item.Text): $(Show-Power $Item (Get-Power $Item))" }

# 4. Phone and one real pass, before the job exists.
if (-not (Test-Path -LiteralPath (Join-Path $Watch 'phone.json'))) {
    & $Python -I -B $Script setup --home $Watch --by $Alerts.ToLowerInvariant()
    if ($LASTEXITCODE -ne 0) { throw 'ALERTS NOT INSTALLED: the phone is not connected. The power settings are done; run -Apply again for the alerts' }
}
& $Python -I -B $Script tick --home $Watch
if ($LASTEXITCODE -ne 0) { throw 'ALERTS NOT INSTALLED: the watcher did not work. The power settings are done' }

# 5. The job. S4U: runs signed out too, and no password is stored.
$Task = @{
    TaskName  = $Job
    Action    = New-ScheduledTaskAction -Execute $Python -Argument "-I -B `"$Script`" tick --home `"$Watch`"" -WorkingDirectory $Watch
    Trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 10)
    Settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Principal = New-ScheduledTaskPrincipal -UserId $Me.Name -LogonType S4U -RunLevel Highest
}
Register-ScheduledTask @Task -Force | Out-Null
$Start = Get-Date
Start-ScheduledTask -TaskName $Job
do { Start-Sleep -Seconds 2; $State = "$((Get-Job).State)"; $Info = Get-Job | Get-ScheduledTaskInfo } until (($State -ne 'Running' -and $Info.LastTaskResult -notin 267009, 267011) -or ((Get-Date) - $Start).TotalSeconds -gt 180)
if ($Info.LastTaskResult -ne 0) { throw "INSTALLED, BUT THE JOB FAILED with code $($Info.LastTaskResult). Send this output, or run -Undo" }
Write-Host "APPLIED. The watcher runs every 10 minutes. To go back: run this script with -Undo"
