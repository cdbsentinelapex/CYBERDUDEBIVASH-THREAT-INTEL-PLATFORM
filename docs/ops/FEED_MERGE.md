# Collected advisories to the public feed

**Status: built and tested offline. Not installed on the publishing host. Nothing published.**

## Cause

On 26 December 2026 the live feed held 168 advisories: 50 CISA entries up to 23 December, and 118 others all collected between 5 and 7 December. The local publisher rebuilds the public files from its checkout's `api/feed.json`. The factory stores what it collects in its own state directory, and no step carried it across. Each publish wrote a new `generated_at`, so health reported fresh.

The host preview the same day showed collection was running (generation 248) but nothing could be published: all 3,385 recent rows were held for missing evidence. The collectors run in a sealed export that contained `scripts`, `agent`, `config` and `ops`, not `data/quality/source_trust_scores.json`. Without that reviewed registry every captured record is stored without `trust_score`, which the publication gate requires. The export now includes it (`ops/portable_pipeline/workspace.py`); the host picks this up when its pinned commit is updated.

## The step

`scripts/merge_ingest_generation.py` is the missing step. It must run after collection and before the publisher generates its files.

| Command | Effect |
|---|---|
| `preview` | Read only: what would be added, what is held back and why |
| `apply` | Backs up `api/feed.json`, then replaces it atomically |
| `age` | Exit 5 when the newest non-CISA advisory was collected more than 24 hours ago |

- Source: only the committed collection, and only when its bytes match the committed hash. Refused while `HOLD.json` exists.
- Gates: the publisher checkout's own provenance, TLP, rejected CVE, 14-day source age and duplicate checks. The publisher's final boundary still runs afterwards.
- Backlog: `trust_score` is filled from the same registry when it is the missing field on a row with captured evidence. Nothing else is filled.
- Balance: new rows of one source stop at the platform's 45% share. The rest wait for the next run.
- Also held: rows whose title is only a CVE number.
- Existing rows stay until the feed reaches 500. Then rows older than 14 days give way to new ones, oldest first. CISA rows always stay.
- Rollback: copy the backup named in the output over `api/feed.json` and publish again.

`ops/local_publisher/Invoke-FeedMergePreview.ps1` runs the preview on the host and writes a report. It changes nothing.

Open: connecting `apply` and `age` to the host publisher, which is not in this repository.
