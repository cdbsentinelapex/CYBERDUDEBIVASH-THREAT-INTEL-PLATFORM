# Gateway release from `ba3b22a27`

Status: prepared for review. Not deployed. Publishing needs a separate approval. The previous release (`8adafe812`) is live.

## What it publishes

| | |
|---|---|
| Worker | `sentinel-apex-gateway`, `--env production` |
| Live now | version `86af6163-faee-49ad-91f3-8d9df2450c1d`, 100 % of traffic, built from `8adafe812` (#1234) |
| New source | `ba3b22a270b383a812b5ede0951cf3993418a226`, folder tree `00efd875cd34823ccfb2240017d675ac3dd2ae10` |
| New bundle | SHA-256 `8f3989cac19f650ef416a00190dda2352c72615ddb6d9e72806d8177eb4ab7a2` (with the commit and run id stamped in) |

| Change since the live version | Effect |
|---|---|
| MISP export, ids | Every event, attribute and organisation id is a valid UUID (version 5) that follows from the advisory and the value, so it is the same in every export. MISP refuses the ids of the live version |
| MISP export, CVEs in the indicator list | They are `vulnerability` attributes, each once, no longer type `other` marked for detection |
| MISP export, tags | Only ATT&CK technique ids carry `mitre-attack:`. Other tags are `sentinel-apex:tag="..."` |
| MISP export, `_apex_meta.id` | New: our own advisory id, which used to be the event id |

Sign-in, plans, prices, limits, secrets, settings, storage connections, schedules, routes and Durable Object migrations do not change.

## The weekly brief (live since the previous release, not changed by this one)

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

If step 4 or 5 fails, the script returns to `86af6163-faee-49ad-91f3-8d9df2450c1d` by itself and says so. Set `CDB_VERIFY_PAID_KEY` in that window to have paid report pages tested as well; the script never prints or stores the key.

## Going back later

Run the command that the script prints after `PUBLISHED`. It uses the tools in the release folder, because Smart App Control can block a freshly downloaded wrangler. Without that folder: Cloudflare dashboard, Workers, `sentinel-apex-gateway`, Deployments, and roll back to version `86af6163-faee-49ad-91f3-8d9df2450c1d`.

No data or migration changes with this release, so nothing else has to be undone. Public answers can stay in the edge cache for up to 5 minutes; paid and signed-in answers are never stored there. No cache purge is needed.

## Relation to the protected handoff

`docs/ops/GATEWAY_RELEASE_HANDOFF_20261210.md` section 1 pins earlier gateway files. This release does not change those pins; the protected operator has to record them again.
