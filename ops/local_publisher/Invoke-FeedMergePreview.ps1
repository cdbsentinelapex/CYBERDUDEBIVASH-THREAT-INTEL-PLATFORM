# READ ONLY. Shows what the feed merge would add on this host and collects the facts needed to connect it to the publisher.
# Writes one report file and its own work folder; changes no feed, state, task or cloud object. Needs PowerShell 7 and Python 3.
param(
    [string]$Cdb = 'C:\CDB',
    [string]$Sha = 'bf553d4435b7e0c932c3bb28149eb2e944476a94',
    [string]$Repo = (Join-Path $Cdb 'repos/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'),
    [string]$StateDir = (Join-Path $Cdb 'factory-live/portable/state')
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Use PowerShell 7 (pwsh)' }
$Work = Join-Path $Cdb ('tmp/feed-merge-' + (Get-Date -Format yyyyMMdd-HHmmss))
$null = New-Item -ItemType Directory -Path $Work -Force
$Report = Join-Path $Work 'report.txt'
$Tool = Join-Path $Work 'scripts/merge_ingest_generation.py'

$Download = @'
import hashlib, sys, urllib.request
from pathlib import Path
FILES = {"scripts/merge_ingest_generation.py": "3fe56a66593553df005f37b2950c9ac74a4ea6b4",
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
$Facts = @'
import collections, json, re, sys
from datetime import datetime, timezone
from pathlib import Path
cdb, repo, state = map(Path, sys.argv[1:4])
def when(p): return datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%MZ") if p.exists() else "MISSING"
def load(p):
    try: return json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception as e: return {"error": f"{type(e).__name__}: {e}"}
ptr = load(state / "state/current.json")
print("HOLD", (state / "HOLD.json").exists(), "POINTER", {k: v for k, v in ptr.items() if k != "files"})
for sid, r in sorted((load(state / "slot_ledger.json").get("slots") or {}).items())[-24:]:
    print("SLOT", sid, {k: str(v)[:90] for k, v in r.items() if not isinstance(v, (dict, list))})
for g in sorted((state / "state/generations").glob("g*")): print("GENERATION", g.name, when(g))
for rel in ("api/feed.json", "data/stix/feed_manifest.json", "api/v1/intel/latest.json"): print("FILE", rel, when(repo / rel))
m = load(state / "state/generations" / str(ptr.get("generation")) / "data/stix/feed_manifest.json")
rows = m if isinstance(m, list) else next((v for v in m.values() if isinstance(v, list)), [])
print("COLLECTED PER DAY", sorted(collections.Counter(str(i.get("processed_at"))[:10] for i in rows).items())[-24:])
new = [i for i in rows if str(i.get("processed_at")) >= "2026-12-08"]
print("COLLECTED SINCE 8 DEC", len(new), collections.Counter(str(i.get("feed_source") or i.get("source"))[:30] for i in new).most_common(15))
nvd = [i for i in new if i.get("feed_source") == "nvd_cve"]
print("NVD", len(nvd), "OTHER", len(new) - len(nvd))
print("MISSING EVIDENCE", collections.Counter(k for i in new for k in ("source_url", "source_name", "retrieval_timestamp", "publication_timestamp", "content_hash", "trust_score", "evidence_count") if not i.get(k)))
def redact(t):
    t = re.sub(r"(?i)((?:token|secret|passw(?:or)?d|api[_-]?key|access[_-]?key\w*|authorization|bearer)\w*[\"']?\s*[=:]\s*)([\"'])[^\"'\n]*\2", r"\1\2<REDACTED>\2", t)
    return re.sub(r"[A-Za-z0-9+/=_-]{32,}", "<REDACTED>", t)
for n in ("p0_autopilot.ps1", "cdb_factory_autopilot.ps1"):
    p = cdb / "ops" / n
    print(f"\n=== {n} (redacted) {when(p)} ===")
    if p.is_file(): print(redact(p.read_text(encoding="utf-8-sig", errors="replace")))
'@
function Add-Part([string]$Title, [object[]]$Text) { [IO.File]::AppendAllLines($Report, [string[]](@("=== $Title ===") + @($Text | ForEach-Object { "$_" }) + '')) }

$Out = $Download | python -X utf8 -I - $Sha $Work 2>&1
if ($LASTEXITCODE -ne 0) { throw "The merge tool could not be downloaded: $Out" }
$Preview = python -X utf8 -B $Tool preview --repo $Repo --state-dir $StateDir --evidence-root $Work 2>&1
$PreviewExit = $LASTEXITCODE
Add-Part "merge preview, exit $PreviewExit" $Preview
Add-Part 'age of the published advisories' (python -X utf8 -B $Tool age --repo $Repo 2>&1)
Add-Part 'host facts' ($Facts | python -X utf8 -I - $Cdb $Repo $StateDir 2>&1)
try {
    $Tasks = Get-ScheduledTask | Where-Object { $_.TaskName -match 'CDB|SENTINEL|APEX|P0' } | ForEach-Object {
        $i = $_ | Get-ScheduledTaskInfo
        '{0} | {1} | last {2:u} result {3} | next {4:u}' -f $_.TaskName, $_.State, $i.LastRunTime, $i.LastTaskResult, $i.NextRunTime
    }
} catch { $Tasks = "UNAVAILABLE: $_" }
Add-Part 'scheduled tasks' $Tasks
$Preview | Out-Host
Write-Host "NOTHING WAS CHANGED. REPORT=$Report"
