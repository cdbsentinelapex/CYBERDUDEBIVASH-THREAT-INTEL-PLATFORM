# Homepage R12: live public dashboard

`/` becomes a live board of exploited vulnerabilities with CISA fix-by dates, a free CVE check, and one path to each plan. Nothing here has been deployed.

- Source: `commercial/r12/src`, built by `scripts/build_r12_homepage.py` into `commercial/r12/staged/public.html` and the root `public.html`.
- Prices and limits come from `config/commercial-contract.json`.
- Data comes from three existing anonymous endpoints: `/api/platform/stats`, `/api/v1/intel/top10.json` and `/api/v1/cve/detail`. No gateway change is needed.
- The page keeps no fallback figures. When the feed is stale or unreachable it says so.
- One inline script, pinned by hash in the page's own security policy. API text is never written as markup.

To change the page, edit `commercial/r12/src`, run the builder, copy the result to `public.html`, and update `APPROVED["public.html"]` in `ops/portable_pipeline/commercial_baseline.py`.

## Release (PowerShell 7)

The Worker holds eight pages, so all eight are uploaded; seven are unchanged. The upload creates a new version and does not touch routes.

### 1. Build and check. Changes nothing

Set `$Sha` to the merged commit and `$Digest` to the approved package digest.

```powershell
$ErrorActionPreference = 'Stop'
$Work = 'C:\CDB\tmp\homepage-' + (Get-Date -Format yyyyMMdd-HHmmss)
$Src = "$Work\src"; $Pkg = "$Work\package"; $Worker = 'cdb-apex-public-showcase'
New-Item -ItemType Directory $Work | Out-Null
git -c http.sslBackend=openssl clone --filter=blob:none --no-checkout https://github.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM.git $Src
if ($LASTEXITCODE -ne 0) { throw 'clone failed' }
git -C $Src config http.sslBackend openssl
git -C $Src merge-base --is-ancestor $Sha origin/main
if ($LASTEXITCODE -ne 0) { throw 'That commit is not on main' }
git -C $Src checkout $Sha -- ops/commercial_release ops/malware_titan ops/portable_pipeline
if ($LASTEXITCODE -ne 0) { throw 'release tool missing at that commit' }
$Tool = "$Src\ops\commercial_release\homepage_release.py"
python $Tool build --repo $Src --commit $Sha --out $Pkg
if ($LASTEXITCODE -ne 0) { throw 'build blocked' }
python $Tool verify --package $Pkg --expect $Digest
if ($LASTEXITCODE -ne 0) { throw 'integrity check failed' }
python $Tool live --package $Pkg --state before
if ($LASTEXITCODE -ne 0) { throw 'production is not in the expected state' }
```

### 2. Record the rollback version. Changes nothing

```powershell
Set-Location $Pkg
$Old = @((npx --yes wrangler@4.177.0 deployments status --name $Worker --json 2>$null | Out-String | ConvertFrom-Json).versions)
if ($Old.Count -ne 1 -or $Old[0].percentage -ne 100) { throw 'expected one live version' }
$Rollback = $Old[0].version_id; "ROLLBACK=$Rollback"
```

### 3. Publish. CHANGES PRODUCTION

```powershell
if ((Read-Host 'Type the full commit id to publish') -cne $Sha) { throw 'not authorized' }
$Out = npx --yes wrangler@4.177.0 versions upload --config wrangler.json --message "Homepage R12 $Sha" 2>&1 | Tee-Object "$Work\upload.txt" | Out-String
if ($LASTEXITCODE -ne 0 -or $Out -notmatch 'Version ID:\s*([0-9a-f-]{36})') { $Out; throw 'upload failed: production is unchanged' }
$New = $Matches[1]
npx --yes wrangler@4.177.0 versions deploy "$New@100%" --name $Worker --message "Homepage R12 $Sha" --yes
if ($LASTEXITCODE -ne 0) { throw 'deploy failed: run step 4, then step 5 if it does not pass' }
```

### 4. Accept. Changes nothing

```powershell
Start-Sleep 60
python $Tool live --package $Pkg --state after
if ($LASTEXITCODE -ne 0) { throw 'acceptance failed: run step 5' }
Start-Process 'https://intel.cyberdudebivash.com/'
```

On a desktop and a phone: the board shows rows with dates, a CVE check returns a result, and each plan button opens its page.

### 5. Roll back. CHANGES PRODUCTION

```powershell
npx --yes wrangler@4.177.0 rollback $Rollback --name $Worker --message 'Homepage R12 rollback' --yes
Start-Sleep 60
python $Tool live --package $Pkg --state before
```
