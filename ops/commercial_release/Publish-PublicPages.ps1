# Publish the corrected public pages: a new version of the Worker that serves 49 pages with their shared style and script.
# Goes back to the previous version and routes by itself if the live check fails. Uses no Git: it downloads the files at one commit and checks each against a pinned hash.
# Needs PowerShell 7, Python 3, Node.js. -CheckOnly stops before the upload. To paste it into a console, wrap the whole file in & { ... }.
param(
    [string]$Sha = 'cf399c8470ae3efcc00bd9650782fae82c15ecba',
    [string]$ExpectedLive = '30d31c7f-152a-4890-b32a-fed8172f8596',
    [string]$Root = 'C:\CDB\tmp',
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 (pwsh)' }
foreach ($Name in 'python', 'npx.cmd') { if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "$Name was not found" } }
$Worker = 'cdb-apex-public-pages'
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
    "ops/commercial_release/public_pages.py": "317a4dc3ca9ef02fa0b42a7bb8ecd8e90ace3525",
    "ops/commercial_release/public_pages_pins.json": "77786083be395f9eb049b464733490cc37e7d633",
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
    $Json = npx.cmd --yes wrangler@4.177.0 deployments status --name $Worker --json 2>$Err | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Host $Json; Get-Content $Err | Out-Host; throw 'Cloudflare did not answer. If this is a sign-in problem, run: npx.cmd --yes wrangler@4.177.0 login' }
    $Live = @(($Json.Substring($Json.IndexOf('{')) | ConvertFrom-Json).versions)
    if ($Live.Count -ne 1 -or $Live[0].percentage -ne 100) { throw 'Expected exactly one live version' }
    $Live[0].version_id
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
    npx.cmd --yes wrangler@4.177.0 triggers deploy --config wrangler.previous.json | Out-Host                  # routes first: the previous version may lack a page that this release adds
    npx.cmd --yes wrangler@4.177.0 rollback $ExpectedLive --name $Worker --message public-pages-rollback --yes | Out-Host
    if (-not (Wait-Live 'before') -or (Get-LiveVersion) -ne $ExpectedLive) {
        throw "ROLLBACK NOT CONFIRMED. Run in ${Pkg}\pages: npx.cmd --yes wrangler@4.177.0 triggers deploy --config wrangler.previous.json ; npx.cmd --yes wrangler@4.177.0 rollback $ExpectedLive --name $Worker --yes"
    }
    throw "ROLLED BACK. $Why The previous version is live."
}

Push-Location $Work                                             # away from any project wrangler or npm configuration
try {
    Write-Host '1/4 Download and check the files'
    python -B $DownloadFile $Sha $Src
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: the files could not be downloaded' }
    python -B $Tool build --source $Src --package $Pkg
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: this is not the approved package' }

    Write-Host '2/4 Check production'
    $Current = Get-LiveVersion
    if ($Current -ne $ExpectedLive) { throw "NOT PUBLISHED: the live version is $Current, not $ExpectedLive" }
    python -B $Tool live --state before
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: production is not in the expected state' }
    if ($CheckOnly) { Write-Host 'CHECKS PASSED. Nothing was published.'; return }

    Write-Host '3/4 Upload and deploy'
    Set-Location (Join-Path $Pkg 'pages')
    $Upload = npx.cmd --yes wrangler@4.177.0 versions upload --config wrangler.json --message public-pages 2>&1 | Out-String
    $UploadExit = $LASTEXITCODE
    [IO.File]::WriteAllText((Join-Path $Work 'upload.txt'), $Upload)
    if ($UploadExit -ne 0 -or $Upload -notmatch 'Version ID:\s*([0-9a-f-]{36})') { Write-Host $Upload; throw 'NOT PUBLISHED: the upload failed' }
    $New = $Matches[1]
    npx.cmd --yes wrangler@4.177.0 versions deploy "$New@100" --name $Worker --message public-pages --yes | Out-Host
    if ($LASTEXITCODE -ne 0) { Undo-Release 'The deploy failed.' }
    npx.cmd --yes wrangler@4.177.0 triggers deploy --config wrangler.json | Out-Host
    if ($LASTEXITCODE -ne 0) { Undo-Release 'The routes could not be set.' }

    Write-Host '4/4 Check the live site (up to 3 minutes)'
    if (-not (Wait-Live 'after')) { Undo-Release 'The live check did not pass.' }
    Write-Host "PUBLISHED. NEW=$New ROLLBACK=$ExpectedLive"
}
finally { Set-Location $Root; Pop-Location }
