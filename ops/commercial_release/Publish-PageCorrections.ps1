# DEPRECATED 2026-12-26: this release is live. Later versions of the two pages are published by Publish-PublicPages.ps1; kept as the record of the first release.
# Publish the corrected dashboard and executive briefing, and redirect four outdated addresses. Removes the release by itself if the live check fails.
# Uses no Git: it downloads 5 small files at one commit and checks each against a pinned hash. Needs PowerShell 7, Python 3, Node.js.
# -CheckOnly stops before the deploy. To paste it into a console, wrap the whole file in & { ... }.
param(
    [string]$Sha = '00287228486f318d5ae93b80167fb131f458e720',
    [string]$Root = 'C:\CDB\tmp',
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 (pwsh)' }
foreach ($Name in 'python', 'npx.cmd') { if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "$Name was not found" } }
$Worker = 'cdb-apex-page-corrections'
$Work = Join-Path $Root ('page-corrections-' + (Get-Date -Format yyyyMMdd-HHmmss))
$Src = Join-Path $Work 'src'; $Pkg = Join-Path $Work 'package'
$Tool = Join-Path $Src 'ops/commercial_release/page_corrections.py'
$null = New-Item -ItemType Directory -Path $Src -Force

$Download = @'
import hashlib, sys, time, urllib.request
from pathlib import Path
sha, src = sys.argv[1], Path(sys.argv[2])
FILES = {
    "ops/malware_titan/__init__.py": "ed9e88bbd98f2f0fa293bb67fee9b6b1fcd85a47",
    "ops/malware_titan/static_release.py": "844b5c43a0a5418584e7d59b4c4a788a3c4fb674",
    "ops/commercial_release/page_corrections.py": "8841e9f5d8a478fb103c2ff2d47596c93d5d6035",
    "dashboard.html": "eb6b75693c4dbf912f22dde908695918a8e4f623",
    "executive-briefing.html": "56ee667f7546f7ce001cc570f0a25713245c2793",
}
for rel, want in FILES.items():
    url = f"https://raw.githubusercontent.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM/{sha}/{rel}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                body = r.read()
            break
        except OSError as err:
            if attempt == 3:
                sys.exit(f"BLOCKED: could not download {rel}: {err}")
            time.sleep(2 ** attempt)
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != want:
        sys.exit(f"BLOCKED: {rel} is not the approved file")
    path = src / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
'@
$DownloadFile = Join-Path $Work 'download.py'
[IO.File]::WriteAllText($DownloadFile, $Download)

function Test-Worker([string]$Name) {
    $null = npx.cmd --yes wrangler@4.177.0 deployments status --name $Name --json 2>$null
    $LASTEXITCODE -eq 0
}

function Wait-Live([string]$State) {
    foreach ($Try in 1..9) {
        Start-Sleep -Seconds 20
        $Text = python -B $Tool live --state $State | Out-String
        if ($LASTEXITCODE -eq 0) { return $true }
    }
    Write-Host $Text
    $false
}

function Undo-Release([string]$Why) {
    Write-Host "$Why Removing the release."
    npx.cmd --yes wrangler@4.177.0 delete --name $Worker --force | Out-Host
    if (-not (Wait-Live 'before')) { throw "ROLLBACK NOT CONFIRMED. Run: npx.cmd --yes wrangler@4.177.0 delete --name $Worker --force" }
    throw "ROLLED BACK. $Why The earlier pages are live again."
}

Push-Location $Work                                             # away from any project wrangler or npm configuration
try {
    Write-Host '1/4 Download and check the files'
    python -B $DownloadFile $Sha $Src
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: the files could not be downloaded' }
    python -B $Tool build --source $Src --package $Pkg
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: this is not the approved package' }

    Write-Host '2/4 Check production'
    if (-not (Test-Worker 'cdb-apex-public-showcase')) { throw 'NOT PUBLISHED: Cloudflare did not answer. If this is a sign-in problem, run: npx.cmd --yes wrangler@4.177.0 login' }
    if (Test-Worker $Worker) { throw "NOT PUBLISHED: $Worker already exists" }
    python -B $Tool live --state before
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: production is not in the expected state' }
    if ($CheckOnly) { Write-Host 'CHECKS PASSED. Nothing was published.'; return }

    Write-Host '3/4 Deploy'
    Set-Location $Pkg
    npx.cmd --yes wrangler@4.177.0 deploy --config wrangler.json | Out-Host
    if ($LASTEXITCODE -ne 0) { Undo-Release 'The deploy failed.' }

    Write-Host '4/4 Check the live site (up to 3 minutes)'
    if (-not (Wait-Live 'after')) { Undo-Release 'The live check did not pass.' }
    Write-Host "PUBLISHED. WORKER=$Worker"
}
finally { Pop-Location }
