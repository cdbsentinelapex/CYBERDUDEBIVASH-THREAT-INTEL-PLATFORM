"""The process exit-code contract (stable; consumed by ``Invoke-CdbApexContinuity.ps1`` and ``config/factory/jobs.json``).

HOLD codes (6, 7, 11, 12) mean "stop and park for an operator": retrying cannot fix them and must not be automatic. They are the
codes listed in ``hold_exit_codes`` for the Local Factory job.
"""
from __future__ import annotations

OK = 0                      # stage completed and its evidence says HEALTHY
INTERNAL = 1                # unexpected defect in the pipeline itself (bug): evidence written when possible
USAGE = 2                   # bad arguments / unknown config keys / unreadable config: nothing was changed
LOCKED = 3                  # another run holds the single-writer lock, or the slot was already committed (see result.reason)
PREFLIGHT_BLOCKED = 4       # prerequisites missing (cold state, no workspace, unsafe budget): nothing was collected
COLLECTION_BLOCKED = 5      # collection ran but its evidence is BLOCKED (not enough healthy sources, no new intel, diversity, ...)
POLICY_VIOLATION = 6        # HOLD: TLP/entitlement/quality policy violated
INTEGRITY_FAILURE = 7       # HOLD: hash mismatch, replayed/tampered data, shrinking state, unsafe artifact
TIMEOUT = 8                 # hard wall-clock ceiling reached; no state was committed
RETRIES_EXHAUSTED = 9       # the slot already consumed its bounded attempts; needs an operator
PREPARED_NOT_PUBLISHED = 10  # candidate prepared (valid) but NOT published: this is never a customer-publication success
ADMISSION_DENIED = 11       # HOLD: protected publication authority refused the candidate
PARTIAL_PUBLICATION = 12    # HOLD: some public files changed and others did not
VERIFICATION_FAILED = 13    # post-publication customer fetch-back did not match

HOLD_CODES = (POLICY_VIOLATION, INTEGRITY_FAILURE, ADMISSION_DENIED, PARTIAL_PUBLICATION)

NAMES = {v: k for k, v in globals().items() if k.isupper() and isinstance(v, int) and k != "HOLD_CODES"}
