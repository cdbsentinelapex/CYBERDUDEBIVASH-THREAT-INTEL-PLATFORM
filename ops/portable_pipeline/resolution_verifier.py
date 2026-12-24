"""Reference host verifier for ``cdb_hold_resolution_receipt/1`` (the extension point ``hold_resolution_verifier.json`` names). Standalone; standard library plus OpenSSH.

It authenticates a receipt by a detached OpenSSH signature (``<receipt>.sig``, namespace ``cdb-hold-resolution``) against an ``allowed_signers`` file the HOST owns and pins by SHA-256.
The signing principal is the receipt's ``authority`` (for example INTEGRITY_REVIEW), so a key enrolled for one authority cannot sign for another.

It ships DISABLED: no key, no allowed_signers and no configuration are in this repository, and none is generated here. Exit 0 = authenticated; anything else is not.
Only PROTECTED_AUTHORITY holds use it. HOST_OPERATOR holds need no receipt.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

NAMESPACE = "cdb-hold-resolution"
SCHEMA_RECEIPT = "cdb_hold_resolution_receipt/1"
AUTHORITY_RE = re.compile(r"^[A-Z][A-Z_]{2,60}$")


def _deny(why: str) -> int:
    print(f"DENIED: {why}")
    return 1


def verify(receipt: Path, hold_id: str, hold_sha256: str, allowed: Path, allowed_sha256: str, ssh_keygen: str) -> int:
    try:
        raw, signers, sig = receipt.read_bytes(), allowed.read_bytes(), Path(str(receipt) + ".sig")
        if hashlib.sha256(signers).hexdigest() != allowed_sha256.lower():
            return _deny("allowed_signers is not the pinned file")
        for line in signers.decode("utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#") and re.search(r"[*?!]", line.split()[0]):
                return _deny("allowed_signers uses a wildcard principal")
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_RECEIPT or doc.get("hold_id") != hold_id or doc.get("hold_sha256") != hold_sha256:
            return _deny("receipt is not bound to this hold")
        if not AUTHORITY_RE.match(str(doc.get("authority") or "")):
            return _deny("receipt authority")
        if not sig.is_file():
            return _deny("no detached signature beside the receipt")
        with tempfile.TemporaryDirectory() as td:                       # the bytes that were pinned are the bytes that are used
            pinned = Path(td) / "allowed_signers"
            pinned.write_bytes(signers)
            r = subprocess.run([ssh_keygen, "-Y", "verify", "-f", str(pinned), "-I", doc["authority"], "-n", NAMESPACE, "-s", str(sig)], input=raw, capture_output=True, timeout=30, check=False)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return _deny(type(exc).__name__)
    if r.returncode != 0:
        return _deny("signature does not verify for this authority")
    print(f"AUTHENTICATED: {doc['authority']}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Authenticate a hold-resolution receipt (OpenSSH detached signature)")
    ap.add_argument("--receipt", required=True)
    ap.add_argument("--hold-id", required=True)
    ap.add_argument("--hold-sha256", required=True)
    ap.add_argument("--allowed-signers", required=True)
    ap.add_argument("--allowed-signers-sha256", required=True)
    ap.add_argument("--ssh-keygen", required=True, help="absolute path of ssh-keygen (never resolved through PATH)")
    a = ap.parse_args(argv)
    if not os.path.isabs(a.ssh_keygen):
        return _deny("--ssh-keygen must be an absolute path")
    return verify(Path(a.receipt), a.hold_id, a.hold_sha256, Path(a.allowed_signers), a.allowed_signers_sha256, a.ssh_keygen)


if __name__ == "__main__":
    sys.exit(main())
