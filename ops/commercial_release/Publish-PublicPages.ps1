# Publish the corrected public pages: 38 pages with their shared style and script (new Worker), dashboard and executive briefing (new version of their Worker).
# Takes both back by itself if the live check fails. Uses no Git: it downloads the files at one commit and checks each against a pinned hash.
# Needs PowerShell 7, Python 3, Node.js. -CheckOnly stops before the deploy. To paste it into a console, wrap the whole file in & { ... }.
param(
    [string]$Sha = 'fca19289f7d9db6a1554d55be46e6185c0e164e5',
    [string]$ExpectedLive = '4021bbbc-8b1d-4bf6-8d38-b4f60e4913fa',
    [string]$Root = 'C:\CDB\tmp',
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 (pwsh)' }
foreach ($Name in 'python', 'npx.cmd') { if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "$Name was not found" } }
$Pages = 'cdb-apex-public-pages'                                # new: rolling back deletes it, and the static site answers again
$Corrections = 'cdb-apex-page-corrections'                      # existing: rolling back returns to $ExpectedLive
$Work = Join-Path $Root ('public-pages-' + (Get-Date -Format yyyyMMdd-HHmmss))
$Src = Join-Path $Work 'src'; $Pkg = Join-Path $Work 'package'
$Tool = Join-Path $Src 'ops/commercial_release/public_pages.py'
$null = New-Item -ItemType Directory -Path $Src -Force

$Download = @'
import hashlib, json, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sha, src = sys.argv[1], Path(sys.argv[2])
TOOL = {
    "ops/malware_titan/__init__.py": "ed9e88bbd98f2f0fa293bb67fee9b6b1fcd85a47",
    "ops/malware_titan/static_release.py": "844b5c43a0a5418584e7d59b4c4a788a3c4fb674",
    "ops/commercial_release/page_corrections.py": "8841e9f5d8a478fb103c2ff2d47596c93d5d6035",
    "ops/commercial_release/public_pages.py": "506524db8189ef1b9ba8a029ec5694f25f517ce2",
    "ops/commercial_release/public_pages_pins.json": "d41a2451ce3adbd05d8b5112a576f14f7d0bde9d",
}
def get(item):
    rel, want = item
    url = f"https://raw.githubusercontent.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM/{sha}/{rel}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                body = r.read()
            break
        except OSError as err:
            if attempt == 3:
                return f"could not download {rel}: {err}"
            time.sleep(2 ** attempt)
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != want:
        return f"{rel} is not the approved file"
    path = src / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
def get_all(files):
    with ThreadPoolExecutor(6) as pool:
        problems = [p for p in pool.map(get, files.items()) if p]
    if problems:
        sys.exit("BLOCKED: " + "; ".join(problems))
get_all(TOOL)
get_all(json.loads((src / "ops/commercial_release/public_pages_pins.json").read_text(encoding="utf-8")))
'@
$DownloadFile = Join-Path $Work 'download.py'
[IO.File]::WriteAllText($DownloadFile, $Download)

function Get-LiveVersion {
    $Err = Join-Path $Work 'wrangler-error.txt'
    $Json = npx.cmd --yes wrangler@4.177.0 deployments status --name $Corrections --json 2>$Err | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Host $Json; Get-Content $Err | Out-Host; throw 'Cloudflare did not answer. If this is a sign-in problem, run: npx.cmd --yes wrangler@4.177.0 login' }
    $Live = @(($Json.Substring($Json.IndexOf('{')) | ConvertFrom-Json).versions)
    if ($Live.Count -ne 1 -or $Live[0].percentage -ne 100) { throw 'Expected exactly one live version' }
    $Live[0].version_id
}

function Test-PagesWorker {
    $null = npx.cmd --yes wrangler@4.177.0 deployments status --name $Pages --json 2>$null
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
    Write-Host "$Why Taking the release back."
    npx.cmd --yes wrangler@4.177.0 rollback $ExpectedLive --name $Corrections --message public-pages-rollback --yes | Out-Host
    npx.cmd --yes wrangler@4.177.0 delete --name $Pages --force | Out-Host
    if (-not (Wait-Live 'before') -or (Get-LiveVersion) -ne $ExpectedLive) {
        throw "ROLLBACK NOT CONFIRMED. Run: npx.cmd --yes wrangler@4.177.0 delete --name $Pages --force ; npx.cmd --yes wrangler@4.177.0 rollback $ExpectedLive --name $Corrections --yes"
    }
    throw "ROLLED BACK. $Why The earlier pages are live again."
}

Push-Location $Work                                             # away from any project wrangler or npm configuration
try {
    Write-Host '1/5 Download and check the files'
    python -B $DownloadFile $Sha $Src
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: the files could not be downloaded' }
    python -B $Tool build --source $Src --package $Pkg
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: this is not the approved package' }

    Write-Host '2/5 Check production'
    $Current = Get-LiveVersion
    if ($Current -ne $ExpectedLive) { throw "NOT PUBLISHED: the live version of $Corrections is $Current, not $ExpectedLive" }
    if (Test-PagesWorker) { throw "NOT PUBLISHED: $Pages already exists" }
    python -B $Tool live --state before
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: production is not in the expected state' }
    if ($CheckOnly) { Write-Host 'CHECKS PASSED. Nothing was published.'; return }

    Write-Host '3/5 Publish the 38 pages'
    Set-Location (Join-Path $Pkg 'pages')
    npx.cmd --yes wrangler@4.177.0 deploy --config wrangler.json | Out-Host
    if ($LASTEXITCODE -ne 0) { Undo-Release 'The deploy of the pages failed.' }

    Write-Host '4/5 Publish the dashboard and the briefing'
    Set-Location (Join-Path $Pkg 'corrections')
    $Upload = npx.cmd --yes wrangler@4.177.0 versions upload --config wrangler.json --message public-pages 2>&1 | Out-String
    $UploadExit = $LASTEXITCODE
    [IO.File]::WriteAllText((Join-Path $Work 'upload.txt'), $Upload)
    if ($UploadExit -ne 0 -or $Upload -notmatch 'Version ID:\s*([0-9a-f-]{36})') { Write-Host $Upload; Undo-Release 'The upload of the dashboard failed.' }
    $New = $Matches[1]
    npx.cmd --yes wrangler@4.177.0 versions deploy "$New@100" --name $Corrections --message public-pages --yes | Out-Host
    if ($LASTEXITCODE -ne 0) { Undo-Release 'The deploy of the dashboard failed.' }

    Write-Host '5/5 Check the live site (up to 3 minutes)'
    if (-not (Wait-Live 'after')) { Undo-Release 'The live check did not pass.' }
    Write-Host "PUBLISHED. WORKER=$Pages NEW=$New ROLLBACK=$ExpectedLive"
}
finally { Set-Location $Root; Pop-Location }
