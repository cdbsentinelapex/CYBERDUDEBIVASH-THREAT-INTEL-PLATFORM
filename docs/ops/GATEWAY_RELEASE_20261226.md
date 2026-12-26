# Gateway release from `74350e78c`

Status: prepared for review. Not deployed. Publishing needs a separate approval. The previous release (`129b693e1`) is live.

## What it publishes

| | |
|---|---|
| Worker | `sentinel-apex-gateway`, `--env production` |
| Live now | version `97702148-afa2-4e3f-ac7a-4ce5d6661046`, 100 % of traffic, built from `129b693e1` (#1207) |
| New source | `74350e78cbcafe2cc310a1874326146820cc3df5`, folder tree `89339fcc00aa14eeb4d944c334283e0f9ac8b293` |
| New bundle | SHA-256 `4f538cb5b17c239e0d9be4b848aaa96d7b5dad55987f11b38136648761c036d1` (with the commit and run id stamped in) |

| Change since the live version | Effect |
|---|---|
| Report pages | Affected versions, weakness type and links from the NVD record; possible ATT&CK techniques with the reason for each, marked as not observed; NVD's public text in full |
| Report values | Scores, grades and technique names are printed instead of `[object Object]` and `NaN` |
| Paid feed | `report_url` on exactly the advisories whose report opens; links to this site's own reports and PDFs that would fail are `null` |
| Report list | Also lists the advisories whose report opens straight from the feed |

Publish this before the feed merge update from the same change. In the other order the new reports open without their links until the gateway follows.

The publication check, sign-in, plans, prices, limits, secrets, storage, schedules, routes and Durable Object migrations do not change.

## How to publish

`ops/gateway_release/Publish-Gateway.ps1` on the publishing computer, PowerShell 7. It uses no Git and does not touch the publishing checkout.

1. Downloads the reviewed files, checks each against its Git hash, builds with the locked tools, and compares the bundle digest. The build uses esbuild's own WebAssembly edition, same version and checked against its hash: Windows Smart App Control blocks the unsigned `esbuild.exe`. The bundle is byte for byte the same. Smart App Control stays on.
2. Stops unless the expected version is live, is also the newest upload (a new version takes over its secrets), and the site is healthy. `-CheckOnly` ends here.
3. Uploads the version without giving it to customers, and compares all settings with the live version.
4. Deploys it at 0 % and tests it on the live site with Cloudflare's version override header. Customers still get the previous version.
5. Switches to 100 % and checks again.

If step 4 or 5 fails, the script returns to `97702148-afa2-4e3f-ac7a-4ce5d6661046` by itself and says so. Set `CDB_VERIFY_PAID_KEY` in that window to have paid report pages tested as well; the script never prints or stores the key.

## Going back later

Run the command that the script prints after `PUBLISHED`. It uses the tools in the release folder, because Smart App Control can block a freshly downloaded wrangler. Without that folder: Cloudflare dashboard, Workers, `sentinel-apex-gateway`, Deployments, and roll back to version `97702148-afa2-4e3f-ac7a-4ce5d6661046`.

No data or migration changes with this release, so nothing else has to be undone. Public answers can stay in the edge cache for up to 5 minutes; paid and signed-in answers are never stored there. No cache purge is needed.

## Relation to the protected handoff

`docs/ops/GATEWAY_RELEASE_HANDOFF_20261210.md` section 1 pins earlier gateway files. This release does not change those pins; the protected operator has to record them again.
