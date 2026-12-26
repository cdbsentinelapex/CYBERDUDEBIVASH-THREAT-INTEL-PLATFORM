# Publish the reviewed gateway version: check, upload, test it on the live site while customers still get the current version, then switch over.
# Goes back to the current version by itself if a check fails. Uses no Git. Needs PowerShell 7, Python 3 and Node.js. See docs/ops/GATEWAY_RELEASE_20261226.md.
# -CheckOnly stops before the upload. The last six parameters exist for the automated test.
param(
    [string]$Sha = '74350e78cbcafe2cc310a1874326146820cc3df5',
    [string]$Tree = '89339fcc00aa14eeb4d944c334283e0f9ac8b293',
    [string]$Bundle = '4f538cb5b17c239e0d9be4b848aaa96d7b5dad55987f11b38136648761c036d1',
    [string]$ExpectedLive = '97702148-afa2-4e3f-ac7a-4ce5d6661046',
    [string]$Root = 'C:\CDB\tmp',
    [switch]$CheckOnly,
    [string]$SourceDir = '',
    [string]$Site = 'https://intel.cyberdudebivash.com',
    [int]$Tries = 4,
    [int]$Wait = 65,    # one try per clock minute: the gateway allows 30 anonymous requests per minute
    [string]$ToolUrl = 'https://registry.npmjs.org/esbuild-wasm/-/esbuild-wasm-0.28.1.tgz',
    [string]$ToolHash = 'a7f183e04f286118e0de48dd2ab9cc6f4b383f35e0245e367b4305e07d3e002c8afe4225151a777b47f33a57881bec01066e8c3375d0adba5eeeca0403ebc920'
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 (pwsh)' }
$Npm, $Npx = $IsWindows ? @('npm.cmd', 'npx.cmd') : @('npm', 'npx')
foreach ($Name in 'python', $Npm, $Npx) { if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) { throw "$Name was not found" } }
$Worker = 'sentinel-apex-gateway'
$RunId = "gateway-release-$($Sha.Substring(0, 9))"
$Work = Join-Path $Root ('gateway-' + (Get-Date -Format yyyyMMdd-HHmmss-fff))
$Pkg = Join-Path $Work 'gateway'
$null = New-Item -ItemType Directory -Path $Pkg -Force
$env:WRANGLER_SEND_METRICS = 'false'
$Here = "Set-Location '$Pkg'; $Npx --no-install "    # this folder has the tools that Windows lets run
$GoBack = "${Here}wrangler versions deploy $ExpectedLive@100 --name $Worker --env= --yes"

$Python = @'
import hashlib, io, json, os, re, shutil, sys, tarfile, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = "cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM"
WORKER = "sentinel-apex-gateway"
LIVE = "129b693e14406d109a57e2339c15e9386cb79ab1"  # the source of the version that is live now
AGENT = "sentinel-apex-readonly-check/1"
stop = lambda text: sys.exit("BLOCKED: " + text)


def blob(body):
    return hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()


def download(url):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": AGENT}), timeout=30) as r:
                return r.read()
        except OSError as err:
            if attempt == 3:
                stop(f"could not download {url.rsplit('/', 1)[-1]}: {err}")
            time.sleep(2 ** attempt)


def prepare(sha, tree, run_id, pkg, source=""):
    """Every file is checked against the Git tree, and the finished bundle against the reviewed one (digest)."""
    pkg = Path(pkg)
    if source:
        files = {p.relative_to(source).as_posix(): p.read_bytes() for p in Path(source).rglob("*") if p.is_file() and "node_modules" not in p.parts}
    else:
        listing = json.loads(download(f"https://api.github.com/repos/{REPO}/git/trees/{tree}?recursive=1"))
        if listing.get("truncated") or listing.get("sha") != tree:
            stop("GitHub did not return the complete file list")
        want = {e["path"]: e["sha"] for e in listing["tree"] if e["type"] == "blob" and "__tests__" not in e["path"]
                and (e["path"].startswith("src/") or e["path"] in ("package.json", "package-lock.json", "wrangler.toml"))}
        with ThreadPoolExecutor(6) as pool:
            files = dict(zip(want, pool.map(lambda p: download(f"https://raw.githubusercontent.com/{REPO}/{sha}/workers/intel-gateway/{p}"), want)))
        wrong = [p for p in want if blob(files[p]) != want[p]]
        if wrong:
            stop(f"{wrong[0]} is not the reviewed file")
    for name, body in files.items():
        path = pkg / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    info = pkg / "src" / "build-info.js"
    text = info.read_text(encoding="utf-8")
    for old, new in (('DEPLOY_COMMIT_SHA = "development"', f'DEPLOY_COMMIT_SHA = "{sha}"'), ('DEPLOY_RUN_ID = "local"', f'DEPLOY_RUN_ID = "{run_id}"'),
                     ('source: "repository-default-non-production"', 'source: "reviewed-gateway-release"')):
        if text.count(old) != 1:
            stop("build-info.js has an unexpected form")
        text = text.replace(old, new)
    info.write_bytes(text.encode("utf-8"))
    print(f"{len(files)} files checked")


def buildtool(pkg, url, want):
    """Smart App Control refuses esbuild.exe, which is not signed. The makers' own WebAssembly edition of the same version runs inside Node.js instead."""
    body = download(url)
    if hashlib.sha512(body).hexdigest() != want:
        stop("the build tool is not the reviewed file")
    home = Path(pkg) / "node_modules" / "esbuild"
    shutil.rmtree(home, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        for member in tar:
            parts = member.name.split("/")
            if not member.isfile() or parts[0] != "package" or ".." in parts:
                stop("the build tool has an unexpected form")
            path = home.joinpath(*parts[1:])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(tar.extractfile(member).read())
    print("the build tool is the reviewed one")


def digest(folder, want):
    got = hashlib.sha256((Path(folder) / "production-entry.js").read_bytes()).hexdigest()
    if got != want:
        stop(f"the built gateway is {got}, not the reviewed {want}")
    print("the built gateway is the reviewed one")


def bindings(old_file, new_file):
    """The new version keeps every setting, secret and storage connection. Nothing is added. Names and values are not printed."""
    def read(file):
        text = Path(file).read_text(encoding="utf-8-sig")
        rows = json.loads(text[text.index("{"):])["resources"]["bindings"]
        return {(b["type"], b["name"]): {k: v for k, v in b.items() if k in ("text", "namespace_id", "bucket_name", "service", "environment", "class_name")} for b in rows}
    old, new = read(old_file), read(new_file)
    if old.keys() - new.keys():
        stop(f"{len(old.keys() - new.keys())} settings of the live version are missing in the new one")
    if new.keys() - old.keys():
        stop("the new version has settings that were not reviewed")
    if any(old[k] != new[k] for k in old):
        stop("a setting differs from the live version")
    print(f"{len(old)} settings unchanged")


# Only two of these (top10 and p31) count toward the free limit of 50 requests a day.
PATHS = ("/api/health/live", "/api/health", "/api/v1/intel/top10.json", "/api/v1/intel/latest.json", "/api/v1/intel/apex.json", "/api/feed.json", "/feed.json", "/latest.json",
         "/api/watchdog/brief", "/api/preview", "/api/reports/index.json", "/reports/index.json", "/reports/2026/12/intel--0000000000000000.html", "/api/v1/p31/observability")


def fetch(site, path, version=None, key=None):
    headers = {"User-Agent": AGENT, "Cache-Control": "no-cache", "Accept": "*/*"}
    if version:
        headers["Cloudflare-Workers-Version-Overrides"] = f'{WORKER}="{version}"'
    if key:
        headers["X-API-Key"] = key
    url = f"{site}{path}?release-check={time.time_ns()}"  # a new address each time, so no stored answer is measured
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
    except OSError as err:
        return 0, {}, str(err).encode()


def snapshot(site, version=None):
    out = {}
    for path in PATHS:
        status, headers, _ = fetch(site, path, version)
        cache = headers.get("cache-control", "").lower()
        out[path] = [status, "not stored" if "no-store" in cache or "private" in cache else "may be stored",
                     headers.get("access-control-allow-origin", ""), headers.get("content-type", "")]
    return out


def commit(site, version=None):
    status, _, body = fetch(site, "/api/health/live", version)
    try:
        data = json.loads(body)
        return status, data.get("deploy_commit_sha"), data.get("deploy_run_id")
    except ValueError:
        return status, None, None


def before(site, file):
    status, sha, _ = commit(site)
    if (status, sha) != (200, LIVE):
        stop(f"the live gateway reports version {sha!r} (status {status}); expected the one that was compared")
    shot = snapshot(site)
    if shot["/api/health"][0] != 200:
        stop(f"/api/health answers {shot['/api/health'][0]}. Wait until the feed is healthy, then start again")
    if any(row[0] in (0, 429) for row in shot.values()):
        stop("an address did not answer, or this computer reached the request limit. Wait two minutes and start again")
    key = os.environ.get("CDB_VERIFY_PAID_KEY")
    if key and fetch(site, "/api/v1/intel/latest.json", None, key)[0] != 200:
        stop("the live gateway refuses the key in CDB_VERIFY_PAID_KEY. Use a working paid key, or remove it to skip the paid pages")
    Path(file).write_text(json.dumps(shot), encoding="utf-8")
    print(f"live gateway healthy, {len(shot)} addresses recorded")


def reports(site, version, key):
    status, _, body = fetch(site, "/api/v1/intel/latest.json", version, key)
    if status != 200:
        return [f"the paid key was refused on the feed ({status})"]
    links = [re.sub(r"^https?://[^/]+", "", str(i.get("report_url") or "")) for i in json.loads(body).get("items", [])]
    seen = []
    for link in [x for x in links if x.startswith("/reports/")][:40]:
        status, _, page = fetch(site, link, version, key)
        if status >= 500 or status == 0:
            return [f"a report page answers {status}"]
        if status == 200:
            seen.append(link)
        if len(seen) == 5:
            break
    if not seen:
        return ["no report page could be opened with the paid key"]
    print(f"{len(seen)} report pages opened with the paid key")
    return []


def after(site, file, sha, run_id, version=""):
    old, problems = json.loads(Path(file).read_text(encoding="utf-8")), []
    if commit(site, version) != (200, sha, run_id):
        sys.exit(f"the new version does not answer yet: {commit(site, version)}")
    new = snapshot(site, version)
    problems += [f"{p}: {old[p]} became {new[p]}" for p in PATHS if old[p] != new[p]]
    status, _, body = fetch(site, "/api/v1/malware-titan/capabilities", version)
    if status != 200 or json.loads(body).get("enabled") is not False:
        problems.append(f"MALWARE TITAN is not reported as off ({status})")
    key = os.environ.get("CDB_VERIFY_PAID_KEY")
    problems += reports(site, version, key) if key else []
    if problems:
        sys.exit("\n".join(problems))
    print("all addresses answer as before" + ("" if key else "; paid pages were not tested (no key given)"))


{"prepare": prepare, "buildtool": buildtool, "digest": digest, "bindings": bindings, "before": before, "after": after}[sys.argv[1]](*sys.argv[2:])
'@
$Tool = Join-Path $Work 'gateway_release.py'
[IO.File]::WriteAllText($Tool, $Python)

function Invoke-Tool([string]$Fail) {
    python -B $Tool @args | Out-Host
    if ($LASTEXITCODE -ne 0) { throw $Fail }
}
function Get-Json([string[]]$Command) {
    $Err = Join-Path $Work 'wrangler-error.txt'
    $Text = & $Npx --no-install wrangler @Command --json 2>$Err | Out-String
    if ($LASTEXITCODE -ne 0 -or $Text -notmatch '[\[{]') { Write-Host $Text; Get-Content $Err | Out-Host; throw 'Cloudflare did not answer. If this is a sign-in problem, run: ' + $Here + 'wrangler login' }
    $Text.Substring($Text.IndexOfAny([char[]]'[{'))
}
function Get-Live {
    $Live = @((Get-Json @('deployments', 'status', '--name', $Worker) | ConvertFrom-Json).versions)
    ($Live | Sort-Object version_id | ForEach-Object { "$($_.version_id)@$($_.percentage)" }) -join ' '
}
function Set-Live([string[]]$Specs, [string]$Message) {
    & $Npx --no-install wrangler versions deploy @Specs --name $Worker --env= --message $Message --yes | Out-Host
    $Want = ($Specs | Sort-Object) -join ' '
    $LASTEXITCODE -eq 0 -and (Get-Live) -eq $Want
}
function Undo-Release([string]$Why) {
    Write-Host "$Why Going back to $ExpectedLive."
    $Back = $false
    try { $Back = Set-Live @("$ExpectedLive@100") 'gateway-release-rollback' } catch { Write-Host $_ }
    if (-not $Back) { throw "ROLLBACK NOT CONFIRMED. Run: $GoBack" }
    throw "ROLLED BACK. $Why The previous version is live."
}
function Test-New([string]$Version) {
    foreach ($Try in 1..$Tries) {
        Start-Sleep -Seconds $Wait
        $script:Text = python -B $Tool after $Site $Before $Sha $RunId $Version 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0) { Write-Host $script:Text.Trim(); return $true }
    }
    Write-Host $script:Text
    $false
}

Push-Location $Pkg
try {
    Write-Host '1/5 Download, check and build'
    Invoke-Tool 'NOT PUBLISHED: the files could not be prepared' prepare $Sha $Tree $RunId $Pkg $SourceDir
    & $Npm ci --ignore-scripts --no-audit --no-fund | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'NOT PUBLISHED: the build tools could not be installed' }
    Invoke-Tool 'NOT PUBLISHED: the build tool could not be prepared' buildtool $Pkg $ToolUrl $ToolHash
    $Out = Join-Path $Work 'bundle'
    $Log = & $Npx --no-install wrangler deploy --dry-run --env production --outdir $Out 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Host $Log; throw 'NOT PUBLISHED: the build failed' }
    Invoke-Tool 'NOT PUBLISHED: this is not the reviewed gateway' digest $Out $Bundle

    Write-Host '2/5 Check production'
    $Current = Get-Live
    if ($Current -ne "$ExpectedLive@100") { throw "NOT PUBLISHED: the live version is $Current, not $ExpectedLive" }
    $Latest = @(Get-Json @('versions', 'list', '--name', $Worker) | ConvertFrom-Json) | Sort-Object number | Select-Object -Last 1
    if ($Latest.id -ne $ExpectedLive) { throw "NOT PUBLISHED: version $($Latest.id) was uploaded after the live one, and a new upload would take over its secrets" }
    $Before = Join-Path $Work 'before.json'
    Invoke-Tool 'NOT PUBLISHED: production is not in the expected state' before $Site $Before
    $OldSettings = Join-Path $Work 'settings-live.json'
    [IO.File]::WriteAllText($OldSettings, (Get-Json @('versions', 'view', $ExpectedLive, '--name', $Worker)))
    if ($CheckOnly) { Write-Host 'CHECKS PASSED. Nothing was published.'; return }

    Write-Host '3/5 Upload without giving it to customers'
    $Upload = & $Npx --no-install wrangler versions upload --env production --tag $RunId --message $RunId 2>&1 | Out-String
    $UploadExit = $LASTEXITCODE
    [IO.File]::WriteAllText((Join-Path $Work 'upload.txt'), $Upload)
    if ($UploadExit -ne 0 -or $Upload -notmatch 'Version ID:\s*([0-9a-f-]{36})') { Write-Host $Upload; throw 'NOT PUBLISHED: the upload failed. Customers still get the previous version.' }
    $New = $Matches[1]
    $NewSettings = Join-Path $Work 'settings-new.json'
    [IO.File]::WriteAllText($NewSettings, (Get-Json @('versions', 'view', $New, '--name', $Worker)))
    Invoke-Tool 'NOT PUBLISHED: the settings differ. Customers still get the previous version.' bindings $OldSettings $NewSettings

    Write-Host '4/5 Test the new version on the live site; customers still get the previous one (up to 5 minutes)'
    try { $Ok = Set-Live @("$New@0", "$ExpectedLive@100") "$RunId-test" } catch { Write-Host $_; $Ok = $false }
    if (-not $Ok) { Undo-Release 'The test deployment was not confirmed.' }
    if (-not (Test-New $New)) { Undo-Release 'The new version did not pass its test.' }

    Write-Host '5/5 Switch over and check again (up to 5 minutes)'
    try { $Ok = Set-Live @("$New@100") $RunId } catch { Write-Host $_; $Ok = $false }
    if (-not $Ok) { Undo-Release 'The switch was not confirmed.' }
    if (-not (Test-New '')) { Undo-Release 'The live check did not pass.' }
    Write-Host "PUBLISHED. COMMIT=$Sha NEW=$New ROLLBACK=$ExpectedLive"
    Write-Host "Only if you ever need the previous version again: $GoBack"
}
finally { Pop-Location }
