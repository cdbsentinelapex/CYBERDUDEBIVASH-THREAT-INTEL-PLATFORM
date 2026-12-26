# Gateway release from `67c26470d`

Status: prepared for review. Not deployed. Publishing needs a separate approval. The previous release (`74350e78c`) is live.

## What it publishes

| | |
|---|---|
| Worker | `sentinel-apex-gateway`, `--env production` |
| Live now | version `74ba2140-6871-49b6-ad29-f52f06a15b96`, 100 % of traffic, built from `74350e78c` (#1210) |
| New source | `67c26470dfb27fe88d83033ba971209b31cf952f`, folder tree `7483e4ce41df7f44490ad79fbdb5fc759391a4c5` |
| New bundle | SHA-256 `da58d62b8f9e2e17f12241fc6018aaefd457bb9865394e0bbbccab4b3370a38f` (with the commit and run id stamped in) |

| Change since the live version | Effect |
|---|---|
| Banner | Every automatically generated report says at the top that no analyst has reviewed it |
| Our own process | The release-gate and self-scoring blocks no longer appear on the page (`SHOW_PROCESS_BLOCKS` in `index.js`); their functions and API routes stay |
| Reading | Text has a readable contrast; pages fit a phone screen |
| Drift explanation | One sentence about low confidence is in plain words |

Which reports open does not change. The publication check, sign-in, plans, prices, limits, secrets, storage, schedules, routes and Durable Object migrations do not change.

## How to publish

`ops/gateway_release/Publish-Gateway.ps1` on the publishing computer, PowerShell 7. It uses no Git and does not touch the publishing checkout.

1. Downloads the reviewed files, checks each against its Git hash, builds with the locked tools, and compares the bundle digest. The build uses esbuild's own WebAssembly edition, same version and checked against its hash: Windows Smart App Control blocks the unsigned `esbuild.exe`. The bundle is byte for byte the same. Smart App Control stays on.
2. Stops unless the expected version is live, is also the newest upload (a new version takes over its secrets), and the site is healthy. `-CheckOnly` ends here.
3. Uploads the version without giving it to customers, and compares all settings with the live version.
4. Deploys it at 0 % and tests it on the live site with Cloudflare's version override header. Customers still get the previous version.
5. Switches to 100 % and checks again.

If step 4 or 5 fails, the script returns to `74ba2140-6871-49b6-ad29-f52f06a15b96` by itself and says so. Set `CDB_VERIFY_PAID_KEY` in that window to have paid report pages tested as well; the script never prints or stores the key.

## Going back later

Run the command that the script prints after `PUBLISHED`. It uses the tools in the release folder, because Smart App Control can block a freshly downloaded wrangler. Without that folder: Cloudflare dashboard, Workers, `sentinel-apex-gateway`, Deployments, and roll back to version `74ba2140-6871-49b6-ad29-f52f06a15b96`.

No data or migration changes with this release, so nothing else has to be undone. Public answers can stay in the edge cache for up to 5 minutes; paid and signed-in answers are never stored there. No cache purge is needed.

## Relation to the protected handoff

`docs/ops/GATEWAY_RELEASE_HANDOFF_20261210.md` section 1 pins earlier gateway files. This release does not change those pins; the protected operator has to record them again.
