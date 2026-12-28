# Gateway release from `8adafe812`

Status: prepared for review. Not deployed. Publishing needs a separate approval. The previous release (`67c26470d`) is live.

## What it publishes

| | |
|---|---|
| Worker | `sentinel-apex-gateway`, `--env production` |
| Live now | version `eb799acc-e08b-4e18-9f0d-5a7558fef16d`, 100 % of traffic, built from `67c26470d` (#1216) |
| New source | `8adafe812d0a283290ff67c8159edf5c0cd1ab37`, folder tree `ec314ae1f2e9c0071d4bf6cebb7e37c9f8f10562` |
| New bundle | SHA-256 `7c7722fab7ba2f87bd28f0338feca98ef5530c3417156ccb2d92b4c097087fc4` (with the commit and run id stamped in) |

| Change since the live version | Effect |
|---|---|
| Weekly brief by email | New and **switched off**. `src/weekly-brief-email.js` runs on the existing 15-minute trigger and stops at once while the switch is off |
| `/api/email/unsubscribe` | New page for the signed link in that mail |
| `/api/admin/weekly-brief` | New operator address (same credential as the cache reset): state, test mail to our own address, on, off |
| Cyber Watchdog brief | Entries of CISA's exploited-vulnerabilities catalog no longer merge into one story, so no entry hides another |

Sign-in, plans, prices, limits, secrets, settings, storage connections, schedules, routes and Durable Object migrations do not change.

## The weekly brief, after publishing

`ops/local_factory/weekly_brief.py` on the publishing computer: `status`, `test`, `enable`, `disable`. Order: publish, `test`, read the mail, then a separate approval, then `enable`. `disable` stops it before the next 15-minute run; no release is needed.

| Rule | Value |
|---|---|
| When | Monday 02:30 UTC (08:00 India time) for 24 hours, until everyone is done |
| Who | Customers with an active PRO, Enterprise or MSSP subscription record who did not unsubscribe. Clients of an MSSP are left out |
| Content | Up to 10 TLP:CLEAR stories of the last 7 days, ranked like the Cyber Watchdog brief. A stale feed sends nothing |
| Limits | 10 customers per run, 80 mails a week. The mail provider's free plan allows 100 a day; the rest stays free for account mails |
| No double mail | Handled customers are recorded per week, and every mail has an idempotency key |
| Records | `weekly_brief:*` in the customer store, 35 days; opt-outs stay. Customers are stored as a hash, never as an address |

The old digest in `workers/revenue-engine` (`runWeeklyDigest`) is deprecated and replaced by this. It stays in the code until that Worker's next release.

## How to publish

`ops/gateway_release/Publish-Gateway.ps1` on the publishing computer, PowerShell 7. It uses no Git and does not touch the publishing checkout.

1. Downloads the reviewed files, checks each against its Git hash, builds with the locked tools, and compares the bundle digest. The build uses esbuild's own WebAssembly edition, same version and checked against its hash: Windows Smart App Control blocks the unsigned `esbuild.exe`. The bundle is byte for byte the same. Smart App Control stays on.
2. Stops unless the expected version is live, is also the newest upload (a new version takes over its secrets), and the site is healthy. `-CheckOnly` ends here.
3. Uploads the version without giving it to customers, and compares all settings with the live version.
4. Deploys it at 0 % and tests it on the live site with Cloudflare's version override header. Customers still get the previous version.
5. Switches to 100 % and checks again.

If step 4 or 5 fails, the script returns to `eb799acc-e08b-4e18-9f0d-5a7558fef16d` by itself and says so. Set `CDB_VERIFY_PAID_KEY` in that window to have paid report pages tested as well; the script never prints or stores the key.

## Going back later

Run the command that the script prints after `PUBLISHED`. It uses the tools in the release folder, because Smart App Control can block a freshly downloaded wrangler. Without that folder: Cloudflare dashboard, Workers, `sentinel-apex-gateway`, Deployments, and roll back to version `eb799acc-e08b-4e18-9f0d-5a7558fef16d`.

No data or migration changes with this release, so nothing else has to be undone. Public answers can stay in the edge cache for up to 5 minutes; paid and signed-in answers are never stored there. No cache purge is needed.

## Relation to the protected handoff

`docs/ops/GATEWAY_RELEASE_HANDOFF_20261210.md` section 1 pins earlier gateway files. This release does not change those pins; the protected operator has to record them again.
