# Gateway release from `129b693e1`

Status: prepared for review. Not deployed. Publishing needs a separate approval.

## What it publishes

| | |
|---|---|
| Worker | `sentinel-apex-gateway`, `--env production` |
| Live now | version `ab2e33ab-3438-4067-9e64-550bed68473c`, 100 % of traffic. Its bundle equals a build of `5e300abf9` (#1177) byte for byte |
| New source | `129b693e14406d109a57e2339c15e9386cb79ab1`, folder tree `134cb7409769cb07a1d212699e78f31012f27c10` |
| New bundle | SHA-256 `9a4383b1070f6c6c9b3608c838f33544e0834342038f3a2a33cdfae3b67effe1` (with the commit and run id stamped in) |

| Change since the live version | Effect |
|---|---|
| #1207 report text | Reports state only what the data shows; EPSS is shown on the right scale; records with structured techniques no longer end in an error page |
| #1187 branding | `CYBERDUDEBIVASH` in the page labels |
| #1183 SLA ping | Clearer reasons when `/api/sla/ping` refuses a request |
| #1189 MALWARE TITAN | Server routes are present but switched off (`MALWARE_TITAN_ENABLED=false`): the capabilities page answers "disabled", the others 503 instead of 404 |

Sign-in, plans, prices, limits, secrets, storage, schedules, routes and Durable Object migrations do not change.

## How to publish

`ops/gateway_release/Publish-Gateway.ps1` on the publishing computer, PowerShell 7. It uses no Git and does not touch the publishing checkout.

1. Downloads the reviewed files, checks each against its Git hash, builds with the locked tools, and compares the bundle digest.
2. Stops unless the expected version is live, is also the newest upload (a new version takes over its secrets), and the site is healthy. `-CheckOnly` ends here.
3. Uploads the version without giving it to customers, and compares all settings with the live version.
4. Deploys it at 0 % and tests it on the live site with Cloudflare's version override header. Customers still get the previous version.
5. Switches to 100 % and checks again.

If step 4 or 5 fails, the script returns to `ab2e33ab-3438-4067-9e64-550bed68473c` by itself and says so. Set `CDB_VERIFY_PAID_KEY` in that window to have paid report pages tested as well; the script never prints or stores the key.

## Going back later

```powershell
npx.cmd --yes wrangler@4.142.0 versions deploy ab2e33ab-3438-4067-9e64-550bed68473c@100 --name sentinel-apex-gateway --yes
```

No data or migration changes with this release, so nothing else has to be undone. Public answers can stay in the edge cache for up to 5 minutes; paid and signed-in answers are never stored there. No cache purge is needed.

## Relation to the protected handoff

`docs/ops/GATEWAY_RELEASE_HANDOFF_20261210.md` section 1 pins earlier gateway files. This release does not change those pins; the protected operator has to record them again.
