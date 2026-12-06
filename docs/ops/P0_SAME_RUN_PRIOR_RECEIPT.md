# P0 same-run prior delivery receipt integration
Parent e69e7279b25026023ac525b1547852ec39e0b8e4. This change adds one bounded read-only job to the existing
publisher, not a scheduled workflow. Disabled by default unless the repository
variable CDB_PRIOR_RECEIPT_CAPTURE_ADMITTED is explicitly set to true after
account-wide request/runtime capacity and cross-runtime writer exclusion are
verified. Never set this based on this candidate alone.
The independent job uses protected main, a pinned sparse checkout, contents:read,
no production secrets, up to five public GETs, and existing body parity checks.
Same-run job outputs carry base64 evidence and its digest. The publisher checks
repository, protected ref, SHA, run ID, attempt, job identity, and digest before
using it. No R2/KV/D1 writes or expanded permissions. The existing rank-based
gate remains unchanged when capture is unavailable. Existing public post-publish
fetchback and all other release gates remain mandatory.
Do not activate on missing shared-account headroom or unverified writer fencing.
Full CI, workflow security review, two successor publications, and entitlement
acceptance are still required. Evidence is a sample, not release certification.
