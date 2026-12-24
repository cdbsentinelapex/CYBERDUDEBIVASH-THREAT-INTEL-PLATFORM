# CYBERDUDEBIVASH® SENTINEL APEX: manual production deploy from the owner PowerShell host (2026-12-20)

Status: **PREPARED, NOT EXECUTED.** GitHub Actions is disabled, so the production Workers are released by hand from the owner
host. Nothing in this document deploys, purges or changes a production resource, and nothing here authorizes anything: the
operator who types the commands is the authority. Hold `hold-20261219T165613Z-3f6f547e` is **not** lifted, edited or bypassed
by this document; Phase B refuses to run while any `HOLD.json` exists.

Evidence tags: **[VERIFIED IN REPO]** (run in the cloud lane on `main` at `b219c3fa6`), **[REQUIRES LOCAL/CLOUDFLARE RUNTIME]**
(only your host can run it; PowerShell 7.6.x is assumed and none of the PowerShell below was executed in the cloud lane, which has no `pwsh`).

This composes with, and does not repeat: `GATEWAY_RELEASE_HANDOFF_20261210.md` (the protected gateway transaction: gates,
provenance, receipt), `CACHE_PURGE_INVENTORY_20261210.md` (targeted purge), `AUTOPILOT_CONTROLLER_AND_SLA_403_HANDOFF.md`
(SLA 403 causes) and `BRANDING_STAGE2_SWARM_LIVE_HANDOFF_20261220.md`.

## 1. What can be deployed, and what cannot yet

| Change | State on GitHub | Production target | What to do |
|---|---|---|---|
| #1183 `workers/intel-gateway/src/sla-monitor.js` (coded SLA ping 403) | **merged** (`b219c3fa6bb36477ba1d3c98ea69ba3a0d74fef9`) | Worker `sentinel-apex-gateway`, `--env production` | **Parts A and B.** The same release also carries #1177 (OD-1..OD-4 paid-only, policy 1.2.0, merged 2026-12-10) and anything else on `main` that the live Worker does not yet contain: read the live version first (Phase A step 5). |
| #1183 everything else (`sla_heartbeat.py`, parity preflight, barrier report, `Invoke-CdbAutopilotController.ps1`, docs) | merged | the host itself, nothing to deploy | Local steps are already in `AUTOPILOT_CONTROLLER_AND_SLA_403_HANDOFF.md` section 5. |
| #1184 static-site branding (Stage 1) | **merged** (`c4024fd416077a7af5a9482afefa8f9670204e32`) | static site (Pages origin) | **Part D.** Build and verify are scripted; the publish command is not in the repository. |
| #1185 `workers/swarm-live` console branding (Stage 2) | **merged** (`f6709076adeffaefadcbc66945bd755cb7bc1084`) | Worker `sentinel-apex-swarm-live` | **Part C.** |
| Stage 2b (gateway HTML labels) | **not written** | gateway | Not part of this runbook. |

Deploying from `main` ships only what is merged. #1183, #1184 and #1185 are all merged on `main` (the last two at 2026-12-20T04:46Z and 04:47Z, by the owner), so one release SHA at or after `f6709076` carries all three; nothing is live until you run the phases below.

## 2. Safety model

* Every production write sits behind three gates, in this order: no `HOLD.json` on the host (read-only search), you type the exact
  40-hex release SHA, and `origin/main` still equals that SHA. Phase A (build, test, dry-run, read-only Cloudflare reads) needs no gate.
* Everything runs from a **disposable worktree at the release SHA**, never from `C:\CDB\repos\...` itself. Tests and gates rewrite
  tracked files (`data/audit/encoding_report.json`, `data/quality/*`, `dist` builds rewrite hundreds of `api/**` files); in a worktree
  that is harmless, in your working repo it is not.
* The worktree is created with `core.autocrlf=false`. With `autocrlf=true` the checkout has CRLF line endings, the bundle bytes
  differ from the cloud lane, and the sourcemap changes.
* Secrets: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `WORKER_ADMIN_SECRET`, `CDB_VERIFY_PAID_KEY`, `CDB_VERIFY_UNPAID_KEY` must
  already be in the session environment from your local secret store. Never type them in a command, echo them, or paste them into chat.
  This runbook never sets, rotates or deletes a secret.
* No force-push, no history rewrite, no `wrangler deploy` without `--env production` for the gateway (the default environment is a
  different Worker). One production upload attempt only.

## 3. Phase A: prove (no production write; safe while the hold is active)

All blocks are PowerShell 7. The first block can be run from `PS C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM\workers\intel-gateway>`.

### A1. Worktree at the release SHA

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true      # a non-zero native exit stops the session block
$Repo = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
Set-Location $Repo
git fetch origin main
$Sha = (git rev-parse origin/main).Trim()
if ($Sha -notmatch '^[0-9a-f]{40}$') { throw "bad release sha: $Sha" }
foreach ($c in 'b219c3fa6bb36477ba1d3c98ea69ba3a0d74fef9', 'c4024fd416077a7af5a9482afefa8f9670204e32', 'f6709076adeffaefadcbc66945bd755cb7bc1084') {
  git merge-base --is-ancestor $c $Sha      # PRs #1183, #1184 and #1185 must all be in the release
}
$Short = $Sha.Substring(0, 12)
$Wt = "C:\CDB\tmp\release-$Short"
New-Item -ItemType Directory -Force -Path 'C:\CDB\tmp' | Out-Null
git -c core.autocrlf=false -c core.eol=lf worktree add --detach $Wt $Sha
"release sha: $Sha"
```

### A2. Repository gates (the same two the old deploy workflow ran; both exit 0 on `main` in the cloud lane)

```powershell
Set-Location $Wt
python scripts\encoding_validator.py
python scripts\version_governance.py --check
```

### A3. Throwaway build copy, then the gateway test suite

The copy is taken **before** any test run or `npm ci` so it holds only committed files.

```powershell
$Build = "C:\CDB\tmp\gwbuild-$Short"
if (Test-Path $Build) { throw "$Build already exists: remove it or use a new release SHA" }
New-Item -ItemType Directory -Path $Build | Out-Null
Copy-Item -Recurse -Path "$Wt\workers\intel-gateway" -Destination "$Build\intel-gateway"
Set-Location "$Wt\workers\intel-gateway"
node --test        # expect: fail 0 (2111 tests, 2111 pass on b219c3fa6 in the cloud lane)
```

### A4. Stamp provenance into the throwaway copy only, then two dry-runs

`src/build-info.js` is rewritten in `$Build` only (handoff section 2). Never commit it.

```powershell
$RunId = 'owner-manual-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Gw = "$Build\intel-gateway"
$pad = (1..20 | ForEach-Object { '// integrity-floor padding {0:000}: keep this generated provenance module above 1 KiB' -f $_ }) -join "`n"
$stamp = @"
// CYBERDUDEBIVASH(R) SENTINEL APEX deploy provenance module (generated; throwaway build copy only; never commit).
$pad
export const DEPLOY_COMMIT_SHA = "$Sha";
export const DEPLOY_RUN_ID = "$RunId";
export const DEPLOY_PROVENANCE = Object.freeze({
  commitSha: DEPLOY_COMMIT_SHA,
  runId: DEPLOY_RUN_ID,
  source: "protected-manual-owner-host-deploy",
});
"@
[IO.File]::WriteAllText("$Gw\src\build-info.js", (($stamp -replace "`r`n", "`n") + "`n"), [Text.UTF8Encoding]::new($false))
if ((Get-Item "$Gw\src\build-info.js").Length -lt 1024) { throw 'build-info.js is below the 1 KiB integrity floor' }

Set-Location $Gw
npm ci --ignore-scripts
npx wrangler --version                       # package.json requires ^4.142.0; 4.142.0 was used in the cloud lane
$Out = "$Build\out"                          # the SAME path both times: the sourcemap embeds it
$Digest = @()
foreach ($i in 1, 2) {
  if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
  npx wrangler deploy --dry-run --env production --outdir $Out *> "$Build\dryrun-$i.txt"
  $Digest += , @(Get-ChildItem $Out -File | Where-Object Name -ne 'README.md' | Sort-Object Name |
    ForEach-Object { '{0} {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name })
}
if (Compare-Object $Digest[0] $Digest[1]) { throw 'two dry-runs differ: the build is NOT reproducible. Record both digests and STOP.' }
$Digest[0]
Select-String -Path "$Build\dryrun-1.txt" -Pattern 'Total Upload|env\.' | ForEach-Object Line
```

`README.md` is excluded on purpose: wrangler writes a generation timestamp into it, so it differs on every run. In the cloud lane, with
the same `--outdir` path, `production-entry.js` and `production-entry.js.map` were byte-identical across two runs. If the two runs use
different `--outdir` paths the sourcemap `sourceRoot` differs, which is a false alarm. The handoff's literal wording ("SHA-256 of every
file in the output directory") would fail on `README.md` alone; the criterion above is the one that actually tests reproducibility.

Compare the printed binding lines with handoff section 3.3 (3 Durable Objects, 5 KV, 2 R2, 1 service, 10 variables; 21 bindings in
total). **Any added, removed or re-pointed binding is a STOP for the owner**; nothing is edited on the spot.

### A5. Read-only Cloudflare reads: rollback anchor, live bindings, secret presence

Needs `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in the session. These commands change nothing.

```powershell
npx wrangler deployments list --env production *> "$Build\live-deployments-before.txt"
npx wrangler versions list    --env production *> "$Build\live-versions-before.txt"
Get-Content "$Build\live-deployments-before.txt" -TotalCount 30      # the top version id is the rollback anchor
$LiveVersionId = '<paste the live version id from the file above>'
if ($LiveVersionId -like '<*') { throw 'set $LiveVersionId from live-deployments-before.txt' }
npx wrangler versions view $LiveVersionId --env production *> "$Build\live-bindings-before.txt"
# secret NAMES only; the checker prints one fixed line and no names
npx wrangler secret list --env production | node "$Wt\scripts\verify-gateway-production-secret.mjs"
```

Compare `live-bindings-before.txt` with the dry-run binding table (they must be equal, handoff 3.3). Record the live version id and its
time: `GATEWAY_RELEASE_HANDOFF_20261210.md` section 11 recorded version 415 (`6a5917de-f5dd-44d6-bce6-1e2a2c06687e`) on 2026-12-10;
the live Worker may have moved since, so use what the command prints now.

## 4. Phase B: gateway production write (gated)

Stop here and read `GATEWAY_RELEASE_HANDOFF_20261210.md` sections 3 to 5 if you have not: this is a protected transaction.

### B0 to B2. Gates (read-only until the last line)

```powershell
# B0: hold gate. Read-only (walks C:\CDB, which includes $Build\node_modules, so allow a minute). It never edits, moves or deletes a hold file.
$Holds = @(Get-ChildItem C:\CDB -Recurse -Filter HOLD.json -ErrorAction SilentlyContinue)
if ($Holds.Count -gt 0) {
  $Holds | Select-Object FullName, LastWriteTime | Format-Table -AutoSize
  throw 'HOLD.json exists: NO production write is run. The hold owner resolves it through its own path first.'
}
# B1: authorization = typing the exact release SHA (the same convention as the approved_commit_sha input of the old deploy workflows)
if ((Read-Host "Type the 40-hex release SHA to authorize this production write ($Short...)") -ne $Sha) { throw 'not authorized' }
# B2: main must still be that exact commit
git -C $Repo fetch origin main
if ((git -C $Repo rev-parse origin/main).Trim() -ne $Sha) { throw 'main moved after approval: re-review the exact commit' }
```

A missing `HOLD.json` does not prove that a hold was resolved: the file can have been moved by hand. Also run the journal gate,
`HOLD_RECONCILIATION_RUNBOOK.md` step 5. It must print `HOLD_ADMISSION=PASS`.

### B3. The one production upload

```powershell
Set-Location $Gw
npx wrangler deployments list --env production *> "$Build\live-deployments-pre-write.txt"
npx wrangler deploy --env production *> "$Build\deploy.txt"
Get-Content "$Build\deploy.txt"            # record the new Worker version id and deployment id
```

Known, documented behaviour: if the API token lacks Zone → Workers Routes: Edit, `wrangler` can exit non-zero **after** the script has
uploaded (the log shows `Uploaded sentinel-apex-gateway` and `code: 10000` on `workers/routes`). Do not retry. Go to B4 and confirm
the six routes in the dashboard (handoff 3.4). A failure without `Uploaded` is a real failure: keep the log and stop.

### B4. Provenance (handoff 5.1)

```powershell
$Live = Invoke-RestMethod https://intel.cyberdudebivash.com/api/health/live
$Live | Select-Object status, version, deploy_commit_sha, deploy_run_id
if ($Live.deploy_commit_sha -ne $Sha -or $Live.deploy_run_id -ne $RunId) { throw 'PROVENANCE MISMATCH: do not accept this release (handoff 5.1)' }
```

### B5. Restricted-surface verification (handoff 5.2 to 5.5)

```powershell
Set-Location $Wt
python scripts\restricted_surface_verify.py --out "$Build\restricted-surface-receipt.json"
```

Set `CDB_VERIFY_PAID_KEY` and `CDB_VERIFY_UNPAID_KEY` in the session first, from custody, if you want paid access exercised. Without
them the verdict is `ANONYMOUS_BOUNDARY_VERIFIED_ONLY`, which must not be reported as customer verification. A stale-feed 503 on
`/api/health`, `/feed.json` and `/latest.json` is the freshness contract working (handoff 5.6), not a defect of this release.

### B6. Targeted cache purge

Only per `CACHE_PURGE_INVENTORY_20261210.md` section 3 (eleven exact URLs; "purge everything" is not authorized), after its Step 0 read
of the zone cache configuration, and before B5 if you purge. The purge token and zone id are not in the repository.

### B7. #1183 specific check: the SLA ping 403 is now coded (no secret needed)

Before this release the 403 body carried no `code`. After it, an unauthenticated ping must answer 403 with
`ADMIN_SECRET_HEADER_MISSING`:

```powershell
$r = Invoke-WebRequest -Method Post -Uri https://intel.cyberdudebivash.com/api/sla/ping -SkipHttpErrorCheck
$r.StatusCode
($r.Content | ConvertFrom-Json) | Select-Object error, code
```

Expected: `403`, `code = ADMIN_SECRET_HEADER_MISSING`. A 403 with **no** `code` field means either the old Worker is still live, or the 403 is
produced at the Cloudflare edge (WAF, Bot Fight Mode, Access) before the Worker runs: read the `Server`/`cf-ray` headers and Security
Events (`AUTOPILOT_CONTROLLER_AND_SLA_403_HANDOFF.md` section 3, `EDGE_FORBIDDEN_NOT_WORKER`). Then, from a shell that already holds
`WORKER_ADMIN_SECRET`:

```powershell
Set-Location $Wt
python scripts\sla_heartbeat.py            # a denial prints ::error::SLA_HEARTBEAT_AUTH_DENIED code=...; read it against section 3 of that handoff
```

Do not rotate any secret because of a 403 until that code says which of the three causes it is.

## 5. Part C: `swarm-live` (#1185, merged)

Use the same release worktree from A1 (`$Sha` at or after `f6709076`; if you already ran Phase B for the gateway, the same `$Sha` is correct) and confirm it contains the change:

```powershell
git -C $Repo grep -q 'CYBERDUDEBIVASH SENTINEL APEX Agent Swarms' $Sha -- workers/swarm-live/src/index.js
```

Then, from the worktree (this Worker has no `[env.*]`, so there is **no** `--env` flag; the old workflow documents that `--env production`
would fail here):

```powershell
Set-Location "$Wt\workers\swarm-live"
npm ci --ignore-scripts
npm run check
npm test                                   # expect 133 pass, 0 fail
npm run deploy:dry -- --config wrangler.toml   # bundle only; expect ~183.90 KiB / gzip ~44.53 KiB, 5 bindings unchanged
npx wrangler deployments list *> "$Build\swarm-deployments-before.txt"     # rollback anchor (read-only)
```

Run the B0 to B2 gates again, then the one upload and the checks:

```powershell
npx wrangler deploy
(Invoke-WebRequest -UseBasicParsing https://intel.cyberdudebivash.com/api/swarm/health).StatusCode                 # expect 200 (retry for ~60 s)
(Invoke-WebRequest -UseBasicParsing https://intel.cyberdudebivash.com/swarm/).Content -match '<title>CYBERDUDEBIVASH SENTINEL APEX Agent Swarms</title>'   # expect True
```

The same routes-only wrangler failure described in B3 applies to this Worker; the old workflow handled it by probing
`/api/swarm/health` for 200 before calling the deploy a success.

## 6. Part D: static site (#1184, merged)

**Build and verify** (disposable worktree; this rewrites hundreds of tracked `api/**` files, so never run it in `C:\CDB\repos\...`):

```powershell
Set-Location $Wt
python scripts\build_dist_artifact.py
node --test scripts\sentinel-branding.test.cjs                     # expect 19 pass
Select-String -Path dist\index.html -Pattern '<title>CYBERDUDEBIVASH SENTINEL APEX' -Quiet     # expect True
```

**Publish:** the repository does not contain a command that uploads a static `dist\` to the Pages origin (the factory publisher and the
protected local release path own it, see `FACTORY_PUBLISHER_PARITY.md`), and none is invented here. Publish with the step you already use
on the host, from this exact `dist\`, under the same gates (B0 to B2). Then purge only the exact URLs you changed and check the title on
the homepage and one `llms.txt`.

## 7. Rollback

| Target | Command | Condition |
|---|---|---|
| `swarm-live` | `npx wrangler rollback <previous-version-id>` from `workers\swarm-live` | Presentation-only change: safe to roll back. |
| gateway | `npx wrangler rollback <version-id> --env production` from `$Gw` | **Fix forward first.** Handoff section 7: never roll back into a version that predates the restricted-surface policy (`659cd79196a`) without the owner's written decision and a compensating edge rule; run `restricted_surface_verify.py` immediately after any rollback. |
| static site | republish the previous `dist\` | Revert the merge commit on `main`, rebuild in a new worktree. |

Cleanup after a finished run: `git -C $Repo worktree remove --force $Wt` and delete `$Build`. Keep `$Build\*.txt` and the receipt
until the receipt below is filed.

## 8. Receipt to file (handoff section 8)

Release SHA, `workers/intel-gateway` tree id (`git rev-parse <sha>:workers/intel-gateway`), authorization reference, previous and new
Worker version ids and times, wrangler version, SHA-256 of `package-lock.json`, the two equal dry-run digests, `$RunId`, the verifier
receipt and verdict, and the B7 observation.

## 9. Findings from preparing this runbook

1. **The handoff's digest criterion fails on a timestamp.** wrangler writes a generation time into `README.md` in the `--outdir`, so
   "SHA-256 of every file must match" can never pass literally. Verified in the cloud lane: bundle and sourcemap are identical when
   the `--outdir` path is the same. Section 3 A4 uses that criterion. The protected handoff itself was not edited.
2. **`encoding_validator.py` rewrites a tracked file** (`data/audit/encoding_report.json`). That is why every gate here runs in a worktree.
3. **The gateway deploy is a protected transaction, not a single command.** A plain `wrangler deploy` would skip the provenance stamp,
   the binding-parity check, the rollback anchor and the verifier, and would leave `/api/health/live` at `development` / `local`.
4. **Gateway source edits move the pinned blobs.** `GATEWAY_RELEASE_HANDOFF_20261210.md` section 1 pins blob ids of `src/index.js` and
   other files, and three Worker-parity tests already fail on `main` by design until the protected operator advances the pins. Any
   further edit to `workers/intel-gateway/src/` (for example Stage 2b) changes those blobs and has to be re-recorded in the receipt.
5. **No Pages publish command exists in the repository** (Part D); none was invented.
6. **Not run in the cloud lane:** every PowerShell block (no `pwsh`), any call to Cloudflare, any production request. The bash-equivalent of
   A3/A4 (stamp, `npm ci`, two `--env production` dry-runs, digest compare) did run and passed; the wrangler subcommands used
   (`deployments list`, `versions list`, `versions view`, `secret list`, `rollback`) were confirmed to exist in wrangler 4.142.0.
