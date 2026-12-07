"""Exit codes of ``independent_ci`` (distinct from the portable pipeline's 0-13 so a scheduler cannot confuse the two tools)."""
from __future__ import annotations

OK = 0                      # certified (certify) / attestation valid, trusted and CERTIFIED (verify)
INTERNAL = 1                # unexpected error in the runner itself: never a pass
USAGE = 2                   # bad arguments or unreadable policy
NOT_CERTIFIED = 20          # at least one mandatory gate FAILED (a real test/script failure)
NOT_VERIFIED = 21           # a mandatory gate was skipped, timed out, used an unsupported construct, lacked a tool or evidence
CANDIDATE_DRIFT = 22        # the candidate or the target baseline moved while certifying, or the checkout is not the commit
ATTESTATION_INVALID = 23    # verify: malformed, tampered, wrong subject, expired, gate-set mismatch or bad signature
ATTESTATION_UNTRUSTED = 24  # verify: signature is valid but the key is not in the trust file (and no explicit key was given)
UNSUPPORTED_HOST = 25       # the gates are bash scripts: a POSIX host (Linux, macOS, WSL2) is required

NAMES = {v: k for k, v in globals().items() if k.isupper() and isinstance(v, int)}
FAILING = {code for code in NAMES if code != OK}


def describe() -> dict:
    return {"exit_codes": {name: code for code, name in sorted(NAMES.items())}}
