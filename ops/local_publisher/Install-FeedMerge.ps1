# Connects the feed merge to the local publisher (p0_autopilot.ps1). Needs PowerShell 7.
#   (no switch)   checks only: downloads the pinned files, tries the merge and the real manifest build on a copy. Changes nothing live.
#   -Apply        the same checks, then installs. The next scheduled publisher run publishes the result.
#                 When it is already installed, only its files are updated; the publisher script is not touched.
#   -Rollback     removes the two added blocks from the publisher. The published feed stays as it is.
#   -Rollback -RestoreFeed   also puts back the feed from before the install.
param(
    [switch]$Apply, [switch]$Rollback, [switch]$RestoreFeed,
    [string]$Cdb = 'C:\CDB',
    [string]$Sha = 'b5d81cb1f72409adaa227ed90940675dcf97d786',
    [string]$Repo = (Join-Path $Cdb 'repos/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'),
    [string]$StateDir = (Join-Path $Cdb 'factory-live/portable/state')
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 (pwsh)' }
if ($Apply -and $Rollback) { throw 'Use -Apply or -Rollback, not both' }
$Ops = Join-Path $Cdb 'ops'
$Publisher = Join-Path $Ops 'p0_autopilot.ps1'
$Home2 = Join-Path $Ops 'feed-merge'
$Step = Join-Path $Home2 'ops/local_publisher/feed_merge_step.py'
$Safe = Join-Path $Ops 'backups/feed-merge'
$Feed = Join-Path $Repo 'api/feed.json'
$Green = Join-Path $Ops 'state/last_green.json'
$Record = Join-Path $Ops 'state/feed_merge.json'
$Bytes = [Text.Encoding]::Latin1                    # one character per byte: the rest of the publisher keeps its exact bytes

$Begin = '    # CDB-FEED-MERGE BEGIN'
$End = '    # CDB-FEED-MERGE END'
$Block1 = @"
$Begin (B2. bring newly collected advisories into api/feed.json; a problem here never stops publishing)
    `$feedStale = `$true
    try {
        `$mergeOut = (& `$PythonExe -X utf8 -B '$Step' step --repo `$RepoRoot --state-dir '$StateDir' --ops `$OpsDir 2>&1) -join ' '
        Write-Log ("FEED_MERGE " + `$mergeOut.Substring(0, [Math]::Min(700, `$mergeOut.Length)))
        `$feedStale = `$mergeOut -notmatch '"stale":false'
    } catch { Write-Log "FEED_MERGE skipped: `$(`$_.Exception.Message)" }
$End

"@
$Block2 = @"
$Begin (the feed is published, but its newest advisory is over 24 hours old: report it like a failed SLA check)
    if (`$feedStale) { Write-Log 'FEED_STALE newest collected advisory is over 24 hours old, or its age is unknown'; exit 2 }
$End

"@
# Line endings and trailing spaces may differ from line to line: match around them, and give each block the ending of the line it precedes.
$Anchor1 = '(?m)^[ \t]*# C\. Generate manifests[^\r\n]*(?<nl>\r?\n)'
$Anchor2 = '(?m)^[ \t]*exit 0[ \t]*(?<nl>\r?\n)(?:[ \t]*\r?\n)*\}[ \t]*(?:\r?\n[ \t]*)*catch[ \t]*(?:\r?\n[ \t]*)*\{'

function Get-Text { $Bytes.GetString([IO.File]::ReadAllBytes($Publisher)) }
function Test-Script([string]$Text) {
    $Errors = $null
    $null = [Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$Errors)
    if ($Errors) { throw "The changed publisher would not parse: $($Errors[0].Message)" }
}
function Set-Publisher([string]$Text) {
    Test-Script $Text
    $Tmp = "$Publisher.new"
    [IO.File]::WriteAllBytes($Tmp, $Bytes.GetBytes($Text))
    [IO.File]::Replace($Tmp, $Publisher, [NullString]::Value)
    if ((Get-Text) -cne $Text) { throw 'The publisher file could not be verified after writing' }
}
function Remove-Blocks([string]$Text) { [regex]::Replace($Text, '(?ms)^    # CDB-FEED-MERGE BEGIN.*?^    # CDB-FEED-MERGE END\r?\n', '') }
function Invoke-Locked([scriptblock]$Do) {
    $Lock = [Threading.Mutex]::new($false, 'Global\CDB_P0_AUTOPILOT_LOCK')
    $Held = $false
    try {
        try { $Held = $Lock.WaitOne(600000) } catch [Threading.AbandonedMutexException] { $Held = $true }
        if (-not $Held) { throw 'The publisher has been running for over 10 minutes. Nothing was changed; try again later' }
        & $Do
    } finally { if ($Held) { $Lock.ReleaseMutex() }; $Lock.Dispose() }
}

$Text = Get-Text
if ($Rollback) {
    $Clean = Remove-Blocks $Text
    if ($Clean -ceq $Text) { throw 'The feed merge is not installed' }
    $Before = Get-ChildItem $Safe -Directory -Filter 'install-*' | Sort-Object Name | Select-Object -Last 1
    if ($RestoreFeed -and -not ($Before -and (Test-Path (Join-Path $Before.FullName 'feed.json')))) { throw 'The feed from before the install was not found. Nothing was changed' }
    Invoke-Locked {
        Set-Publisher $Clean
        if ($RestoreFeed) {
            Copy-Item (Join-Path $Before.FullName 'feed.json') $Feed -Force
            Copy-Item (Join-Path $Before.FullName 'last_green.json') $Green -Force   # its count is the publisher's minimum feed size
        }
        Remove-Item $Record -Force -ErrorAction SilentlyContinue
    }
    Write-Host "ROLLED BACK. PUBLISHER_SHA256=$((Get-FileHash $Publisher).Hash) FEED_RESTORED=$([bool]$RestoreFeed)"
    return
}

$Installed = $Text.Contains('CDB-FEED-MERGE')
$Current = $Text
$Text = Remove-Blocks $Text
$At1 = [regex]::Matches($Text, $Anchor1)
$At2 = [regex]::Matches($Text, $Anchor2)
if ($At1.Count -ne 1 -or $At2.Count -ne 1 -or $At1[0].Index -gt $At2[0].Index -or -not $Text.Contains('sync_kev_provenance.py')) {
    Write-Host "PLACES FOUND: before the manifest build $($At1.Count), after publishing $($At2.Count). Lines that should match, with hidden characters shown:"
    $Lines = $Text -split '(?<=\n)'
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i] -match 'Generate manifests|exit 0|^\s*catch|generate_api_manifests') { Write-Host ('  {0}: {1}' -f ($i + 1), ($Lines[$i] -replace "`r", '<CR>' -replace "`n", '<LF>' -replace "`t", '<TAB>' -replace '[^\x20-\x7e]', '<?>')) }
    }
    throw 'BLOCKED: the publisher is not the version this was written for. Nothing was changed'
}
$New = $Text.Insert($At2[0].Index, ($Block2 -replace "`r?`n", $At2[0].Groups['nl'].Value)).Insert($At1[0].Index, ($Block1 -replace "`r?`n", $At1[0].Groups['nl'].Value))
Test-Script $New
if ((Remove-Blocks $New) -cne $Text) { throw 'BLOCKED: the rollback would not restore the exact publisher. Nothing was changed' }
if ($Installed -and $New -cne $Current) { throw 'BLOCKED: the installed blocks are not the expected ones. Nothing was changed' }
if ($Text -notmatch "(?m)^\`$PythonExe\s*=\s*'([^']+)'") { throw 'BLOCKED: the publisher Python was not found' }
$Python = $Matches[1]

$Work = Join-Path $Cdb ('tmp/feed-merge-install-' + (Get-Date -Format yyyyMMdd-HHmmss))
$Files = Join-Path $Work 'files'
$null = New-Item -ItemType Directory -Path $Files -Force
$Download = @'
import hashlib, sys, urllib.request
from pathlib import Path
FILES = {"scripts/merge_ingest_generation.py": "d2eaa6724098171da406ed11a8cacc5904c1f32b",
         "ops/local_publisher/feed_merge_step.py": "254921d9ffe649555c2b9f524e5c929f9181f100",
         "scripts/official_scores.py": "711373dd21c3374eb4ca47ba252b05d9d39e03e2",
         "scripts/attack_evidence.py": "d7ec4bcca4212d3b3b9d8d0990190d9f595d3c6b",
         "scripts/nvd_content.py": "fef875518199732b9fcf212cd750e5564abe4698",
         "scripts/p20_evidence_chain_enricher.py": "b0ce2b1c3c21ced3afcf29c6439378abb300d88e",
         "data/cwe/cwe_names.json": "dd61f986eb30974628202ee2e558f5f405018338",
         "data/attck/enterprise-attack.json": "699eb9e404c55650b240b9bcd07f0acade9a7490",
         "data/attck/attack_release_pin.json": "d8935e66831ea7f695fb9b01d27659334b8e7588",
         "agent/p0_r39_evidence.py": "30ec3dc2034026d238f9315f7cb87c546ef66d3b",
         "data/quality/source_trust_scores.json": "a94d0b0065497096350bcd16513e92b69d533065"}
for name, want in FILES.items():
    url = f"https://raw.githubusercontent.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM/{sys.argv[1]}/{name}"
    body = urllib.request.urlopen(url, timeout=30).read()
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != want:
        sys.exit(f"BLOCKED: {name} is not the expected file")
    target = Path(sys.argv[2]) / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
'@
$Out = $Download | & $Python -X utf8 -I - $Sha $Files 2>&1
if ($LASTEXITCODE -ne 0) { throw "The files could not be downloaded: $Out" }

Write-Host 'Trying the merge and the manifest build on a copy...'
$Trial = & $Python -X utf8 -B (Join-Path $Files 'ops/local_publisher/feed_merge_step.py') trial --repo $Repo --state-dir $StateDir --ops $Ops --work (Join-Path $Work 'trial') 2>&1
$TrialExit = $LASTEXITCODE
Remove-Item (Join-Path $Work 'trial') -Recurse -Force -ErrorAction SilentlyContinue
$Trial | Out-Host
if ($TrialExit -ne 0) { throw 'TRIAL FAILED. Nothing was changed' }
if (-not $Apply) { Write-Host "CHECKS PASSED. NOTHING LIVE WAS CHANGED. PUBLISHER_SHA256=$((Get-FileHash $Publisher).Hash)"; return }

Invoke-Locked {
    if ((Get-Text) -cne $Current) { throw 'The publisher changed while this ran. Nothing was installed' }
    $Before = Join-Path $Safe ($(if ($Installed) { 'update-' } else { 'install-' }) + (Get-Date -Format yyyyMMdd-HHmmss))
    $null = New-Item -ItemType Directory -Path $Before -Force
    Copy-Item $Publisher, $Feed, $Green $Before
    if ($Installed) { Copy-Item $Home2 (Join-Path $Before 'feed-merge') -Recurse }
    $null = New-Item -ItemType Directory -Path $Home2 -Force
    Copy-Item (Join-Path $Files '*') $Home2 -Recurse -Force
    if (-not (Test-Path $Step)) { throw 'The merge files could not be copied. The publisher was not changed' }
    if (-not $Installed) { Set-Publisher $New }
    Write-Host "$(if ($Installed) { 'UPDATED' } else { 'INSTALLED' }). BACKUP=$Before"
}
Write-Host 'The next scheduled publisher run (within 45 minutes) publishes the result.'
