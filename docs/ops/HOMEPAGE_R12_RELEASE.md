# Homepage R12: live public dashboard

`/` becomes a live board of exploited vulnerabilities with CISA fix-by dates, a free CVE check, and one path to each plan. Live since 26 December 2026; with the corrected pricing page as Worker version `13f25ea2-ba8b-4bc9-a5ab-af6738cb5f64`.

- Source: `commercial/r12/src`, built by `scripts/build_r12_homepage.py` into `commercial/r12/staged/public.html` and the root `public.html`.
- Prices and limits come from `config/commercial-contract.json`.
- Data comes from three existing anonymous endpoints: `/api/platform/stats`, `/api/v1/intel/top10.json` and `/api/v1/cve/detail`. No gateway change is needed.
- The page keeps no fallback figures. When the feed is stale or unreachable it says so.
- One inline script, pinned by hash in the page's own security policy. API text is never written as markup.

To change the page, edit `commercial/r12/src`, run the builder, copy the result to `public.html`, and update `APPROVED["public.html"]` in `ops/portable_pipeline/commercial_baseline.py`.

## Release (PowerShell 7)

The Worker holds eight pages, so all eight are uploaded; seven are unchanged. The upload creates a new version and does not touch routes.

One script does everything: `ops/commercial_release/Publish-Homepage.ps1`. It checks the files and production, uploads, deploys and verifies. If the live site does not pass within three minutes it rolls back to the version that was live before.

```powershell
pwsh -NoProfile -File ops\commercial_release\Publish-Homepage.ps1 -CheckOnly
```

```powershell
pwsh -NoProfile -File ops\commercial_release\Publish-Homepage.ps1
```

The first command changes nothing. The second **changes production** and ends with `PUBLISHED`, `NOT PUBLISHED` or `ROLLED BACK`.

On a desktop and a phone afterwards: the board shows rows with dates, a CVE check returns a result, and each plan button opens its page.

For a later release, update the commit, package digest, live version and file hashes at the top of the script. Set `PREVIOUS_LIVE` in `commercial_baseline.py` to the pages that change.

### Why it does not use Git

The first attempt on 26 December 2026 used a partial clone (`--filter=blob:none`). On the release host each file was downloaded on demand, then Git reported `unable to read sha1 file` and the checkout failed before anything was uploaded. A full clone is about 3 GB of files. The script downloads the 13 files it needs instead and checks each against its pinned hash.

## Page corrections: dashboard and executive briefing

`dashboard.html`, `executive-briefing.html` and every address without `.html` come from the static site, last built on 7 December 2026. They still state daily advisory limits that no plan has. The static site is published by a GitHub Actions build, which is not used, so the corrected pages get their own assets-only Worker, `cdb-apex-page-corrections`.

| Address | Answer |
|---|---|
| `/dashboard.html`, `/executive-briefing.html` | The corrected pages |
| `/dashboard`, `/executive-briefing`, `/pricing`, `/index` | 302 to the current page |

- The route matches the exact address, so an old address with a query string still reaches the static site.
- `ops/commercial_release/page_corrections.py` builds and checks the package and never deploys. `Publish-PageCorrections.ps1` checks, deploys and verifies; `-CheckOnly` changes nothing.
- Rollback is `npx.cmd --yes wrangler@4.177.0 delete --name cdb-apex-page-corrections --force`. It removes the routes and the static site answers again. The script does this itself when the live check fails.
- After a full static site build, delete this Worker once that build carries the corrected pages.
