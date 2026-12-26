# Collected advisories to the public feed

**Status: live on the publishing host since 26 December 2026, 05:16 UTC. Rows with analysis are kept since 06:05 UTC.**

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
- Balance: no source passes the platform's 45% share. When one offers more, its most severe recent rows are kept.
- Critical rows (official CVSS 9.0 or higher, or in CISA's exploited list) stay for 7 days after publication. They count towards their source's share and take at most half of the room left by CISA rows and rows with analysis; the newest win.
- Severity: the publisher lowers a critical claim without enough evidence (`enforce_public_risk_truth`). The merge applies the same rule before ranking. Without it, the live feed swapped 46 NVD rows on every run on 26 December. The trial checks that a second run changes nothing.
- Also held: rows whose title is only a CVE number.
- Above 500 rows the oldest rows give way to newer ones. CISA rows always stay. A row with analysis (report, PDF, indicators, ATT&CK mapping, confidence) only gives way to a newer row with analysis.
- The first live run replaced all 118 rows with analysis by newer rows without any. `--earlier` brings such rows back from the feed the installer saved.
- Indicators: a value stays only when the advisory's own text gives it as one: a file hash written out, or an address made unclickable (`evil[.]com`, `hxxp://`). `true_indicators` also removes the counts, scores and sentences built on the others, and recalculates the confidence label and patch priority with the platform's own thresholds. The trial fails if a published row still lists a false one. `-RestoreFeed` and the feed backups bring the uncorrected values back.
- Official scores (`scripts/official_scores.py`): before the merge, the step asks NVD (CVSS v3) and FIRST.org (EPSS) about the CVEs in the feed and then about recently collected ones, for at most about 75 seconds plus one request. Answers are kept in `C:\CDB\ops\state\official_scores.json` and asked again after 72 hours (rated), 6 hours (not rated yet) or 12 hours (EPSS). If a source cannot be reached, the remembered scores are used. A CVSS score must equal the score of its own vector. NVD's own rating wins over the CVE issuer's. An advisory gets a CVSS score only when it is about one CVE. CISA rows are not rated.
- A verified CVSS rating decides the severity. The publisher's evidence limit still applies to the risk score, so a CVSS 9.8 advisory without known exploitation is CRITICAL with a risk score of at most 8.5.
- Confidence: rows without a label get one from `confidence_corroboration_engine.py`, with its reasons and a patch deadline. A deadline text that speaks of confirmed exploitation needs evidence of exploitation.
- ATT&CK techniques (`scripts/attack_evidence.py`): a row without full analysis gets a technique only where its own text or its verified CVSS vector supports one. Each entry is marked `ANALYST_INFERENCE` and `HYPOTHESIS_NOT_OBSERVED` and quotes its basis. Names and tactics come from the pinned ATT&CK release, which the installer delivers with the mapping; if that cannot be verified, nothing is mapped. They are stored in `attck_techniques` and `attck_technique_ids`, not in `ttps` or `mitre_techniques`, which mark rows with full analysis and would keep the row in the feed forever. The mapping is worked out again on every run, so it follows changed scores. CISA rows and rows with full analysis are not touched.
- NVD content (`scripts/nvd_content.py`): the same NVD request also returns the issuer's description, the weakness type (CWE), the affected products with versions, and the links. An advisory about one CVE gets them as `nvd_record`, and the product names as `affected_products`. Texts are quoted, not rewritten; the advisory's own description stays.
  - Links are named by what can be verified: `patch` and `vendor_advisory` by NVD's tag, by a project's own GitHub advisory, or when the vendor issued the CVE and links to its own domain; `code_change`, `release`, `issuer_page` and `other` by their address. A code change is not called a fix. Links that NVD tags as exploit or broken are left out.
  - Versions are given only when the whole list can be put into words. Otherwise only the product is named, because a partial list could read as "not affected".
  - Weakness names come from MITRE's CWE 4.14 list in `data/cwe`, with its licence.
  - The content is in the paid feed only, apart from top-10 entries. It does not make an advisory pass the report gate and does not count as full analysis. A CVE that NVD rejects loses it.
  - Scores remembered from before this step are asked again once, at most about 1,200 CVEs per run, those in the feed first.
- Report evidence (`add_report_evidence`): a collected advisory about one CVE whose NVD record links a patch, vendor advisory, code change or release also gets the evidence record (`evidence_chain`, `cve`, `ttp_count`) that the gateway's publication check reads. It restates the source, dates and gaps already on the row. The check itself is unchanged and decides alone whether a report opens. An advisory that loses its link loses the evidence again.
  - `report_url` is not written here: it marks rows with full analysis and adds to the trust score the check uses. The gateway adds the link when it serves the paid feed.
  - The trial fails if the paid feed grows beyond 90,000 values. The gateway refuses to serve a feed above 100,000.
- NVD asks services that use its API to show: "This product uses the NVD API but is not endorsed or certified by the NVD."

## In the publisher

`ops/local_publisher/Install-FeedMerge.ps1` adds two marked blocks to `C:\CDB\ops\p0_autopilot.ps1`:

1. Between the CISA sync (B) and the manifest build (C): run `feed_merge_step.py`. It always exits 0, so a problem never stops publishing.
2. After a successful publish: exit 2, like a failed SLA check, when the newest non-CISA advisory was collected over 24 hours ago.

| Command | Effect |
|---|---|
| no switch | Tries the merge and the real manifest build on a copy. Nothing live changes |
| `-Apply` | The same trial, then a backup and the install, under the publisher's own lock. When already installed: updates its files only |
| `-Rollback` | Removes the two blocks; the publisher returns to its exact earlier bytes |
| `-Rollback -RestoreFeed` | Also restores the feed and the publisher's minimum-size record from before the install |

If a merged feed is not published within three runs, the step restores the earlier feed, pauses for 6 hours and then tries again. Look for `FEED_MERGE` and `FEED_STALE` in `C:\CDB\ops\logs\p0_autopilot.log`.
