# Publish the approved commercial pages (homepage, pricing and six others): check, upload, deploy, verify. Rolls back by itself if production is not healthy afterwards.
# Uses no Git: it downloads 13 small files at one commit and checks each against a pinned hash. Needs PowerShell 7, Python 3, Node.js.
# -CheckOnly stops before the upload. To paste it into a console, wrap the whole file in & { ... }.
param(
    [string]$Sha = '924c7ace77a316b322ef880b365b2ba51918392e',
    [string]$Digest = '8db7ab63e85160bd67b61f7213af0fb2f01f3e10425dbbd2f35fe8bbaf91128f',
    [string]$ExpectedLive = 'b458f092-b465-4d2a-a8d7-21ee95badafc',
    [string]$Root = 'C:\CDB\tmp',
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 (pwsh)' }
foreach ($Name in 'python', 'npx.cmd') { if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "$Name was not found" } }
$Worker = 'cdb-apex-public-showcase'
$Work = Join-Path $Root ('homepage-' + (Get-Date -Format yyyyMMdd-HHmmss))
$Src = Join-Path $Work 'src'; $Pkg = Join-Path $Work 'package'
$Tool = Join-Path $Src 'ops/commercial_release/homepage_release.py'
$null = New-Item -ItemType Directory -Path $Src -Force

$Prepare = @'
import hashlib, sys, time, urllib.request
from pathlib import Path
sha, src, pkg = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
TOOL = {
    "ops/malware_titan/__init__.py": "ed9e88bbd98f2f0fa293bb67fee9b6b1fcd85a47",
    "ops/malware_titan/static_release.py": "844b5c43a0a5418584e7d59b4c4a788a3c4fb674",
    "ops/portable_pipeline/__init__.py": "ae8c8df971e82bf26268f351c4c3e431e56cf992",
    "ops/portable_pipeline/commercial_baseline.py": "8ec44e2dc1c0fe274d2b19a32df2fcaed74fd7a9",
    "ops/commercial_release/homepage_release.py": "948a3b98f88301197b2c51b6fa1f9cf643283c84",
}
def get(rel, want):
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
for rel, want in TOOL.items():
    get(rel, want)
sys.path.insert(0, str(src))
from ops.commercial_release import homepage_release as release
for rel, want in release.CB.APPROVED.items():
    get(rel, want)
release.git = lambda repo, *args: (repo / args[-1].split(":", 1)[1]).read_bytes()
print("package_sha256", release.build(src, sha, pkg)["package_sha256"])
'@
$PrepareFile = Join-Path $Work 'prepare.py'
[IO.File]::WriteAllText($PrepareFile, $Prepare)

function Get-LiveVersion {
    $Err = Join-Path $Work 'wrangler-error.txt'
    $Json = npx.cmd --yes wrangler@4.177.0 deployments status --name $Worker --json 2>$Err | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Host $Json; Get-Content $Err | Out-Host; throw 'Cloudflare did not answer. If this is a sign-in problem, run: npx.cmd --yes wrangler@4.177.0 login' }
    $Live = @(($Json.Substring($Json.IndexOf('{')) | ConvertFrom-Json).versions)
    if ($Live.Count -ne 1 -or $Live[0].percentage -ne 100) { throw 'Expected exactly one live version' }
    $Live[0].version_id
}

function Undo-Release([string]$Why) {
    Write-Host "$Why Rolling back to $ExpectedLive."
    npx.cmd --yes wrangler@4.177.0 rollback $ExpectedLive --name $Worker --message commercial-pages-rollback --yes | Out-Host
    if ($LASTEXITCODE -ne 0 -or (Get-LiveVersion) -ne $ExpectedLive) { throw "ROLLBACK NOT CONFIRMED. Run: npx.cmd --yes wrangler@4.177.0 rollback $ExpectedLive --name $Worker --yes" }
    throw "ROLLED BACK. $Why The previous version is live."
}

Push-Location $Work                                             # away from any project wrangler or npm configuration
try {
    Write-Host '1/4 Download and check the files'
    python -B $PrepareFile $Sha $Src $Pkg
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: the files could not be prepared' }
    python -B $Tool verify --package $Pkg --expect $Digest
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: this is not the approved package' }

    Write-Host '2/4 Check production'
    $Current = Get-LiveVersion
    if ($Current -ne $ExpectedLive) { throw "NOT PUBLISHED: the live version is $Current, not $ExpectedLive" }
    python -B $Tool live --package $Pkg --state before
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: production is not in the expected state' }
    if ($CheckOnly) { Write-Host 'CHECKS PASSED. Nothing was published.'; return }

    Write-Host '3/4 Upload and deploy'
    Set-Location $Pkg
    $Upload = npx.cmd --yes wrangler@4.177.0 versions upload --config wrangler.json --message commercial-pages 2>&1 | Out-String
    $UploadExit = $LASTEXITCODE
    [IO.File]::WriteAllText((Join-Path $Work 'upload.txt'), $Upload)
    if ($UploadExit -ne 0 -or $Upload -notmatch 'Version ID:\s*([0-9a-f-]{36})') { Write-Host $Upload; throw 'NOT PUBLISHED: the upload failed' }
    $New = $Matches[1]
    npx.cmd --yes wrangler@4.177.0 versions deploy "$New@100" --name $Worker --message commercial-pages --yes | Out-Host
    if ($LASTEXITCODE -ne 0 -or (Get-LiveVersion) -ne $New) { Undo-Release 'The deploy was not confirmed.' }

    Write-Host '4/4 Check the live site (up to 3 minutes)'
    foreach ($Try in 1..9) {
        Start-Sleep -Seconds 20
        $Text = python -B $Tool live --package $Pkg --state after | Out-String
        if ($LASTEXITCODE -eq 0) { Write-Host "PUBLISHED. NEW=$New ROLLBACK=$ExpectedLive"; return }
    }
    Write-Host $Text
    Undo-Release 'The live check did not pass.'
}
finally { Pop-Location }
