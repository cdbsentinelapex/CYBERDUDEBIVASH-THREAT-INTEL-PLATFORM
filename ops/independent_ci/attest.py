"""Authenticated attestation for an independent CI certification (Ed25519, domain-separated, canonical JSON).

Custody. The private key is generated and held OUTSIDE the repository by whoever owns certification (the protected runtime host).
``keygen`` refuses to write inside a git work tree. The repository carries only ``config/independent_ci_trust.json`` (public keys),
which ships EMPTY: until a reviewed change adds a key, every attestation verifies as UNTRUSTED. Nothing here talks to GitHub.

What a valid attestation proves: the holder of a trusted key states that THESE gate definitions, run on THIS exact candidate commit
against THIS target baseline, produced THESE per-step output hashes. It does not make a GitHub check pass and is not merge authority.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import exitcodes

SCHEMA_ENVELOPE = "cdb_independent_ci_attestation/1"
SCHEMA_STATEMENT = "cdb_independent_ci_statement/1"
DOMAIN = b"cdb-independent-ci-attestation/1\n"
TRUST_SCHEMA = 1
CLOCK_SKEW = timedelta(minutes=5)


class AttestError(RuntimeError):
    pass


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise AttestError("the `cryptography` package (>=42) is required for signing and verification: pip install cryptography") from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id(public_raw: bytes) -> str:
    return sha256_hex(public_raw)[:32]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _in_git_worktree(path: Path) -> bool:
    """True if ``path`` would live inside a git work tree. Checks the nearest EXISTING ancestor, so nothing is created to find out."""
    d = Path(path).resolve().parent
    while not d.exists() and d != d.parent:
        d = d.parent
    r = subprocess.run(["git", "-C", str(d), "rev-parse", "--is-inside-work-tree"], capture_output=True, check=False)
    return r.returncode == 0 and r.stdout.strip() == b"true"


def generate_key(out: Path) -> Dict[str, str]:
    """Write a new Ed25519 private key (PKCS#8 PEM, mode 0600) to ``out`` and return the public half. Refuses repository paths."""
    _, serialization, Priv, _ = _crypto()
    out = Path(out)
    if out.exists():
        raise AttestError(f"{out} already exists; refusing to overwrite a signing key")
    if _in_git_worktree(out):
        raise AttestError("refusing to create a signing key inside a git work tree: keep private keys outside the repository")
    out.parent.mkdir(parents=True, exist_ok=True)
    key = Priv.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"key_id": key_id(raw), "public_key": _b64(raw), "private_key_file": str(out)}


def load_private(path: Path):
    _, serialization, Priv, _ = _crypto()
    p = Path(path)
    try:
        if os.name != "nt" and (p.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO)):
            raise AttestError(f"{p} is accessible by group/other; chmod 600 it (a signing key must be private)")
        key = serialization.load_pem_private_key(p.read_bytes(), password=None)
    except OSError as exc:
        raise AttestError(f"cannot read signing key {p}: {exc}") from exc
    except ValueError as exc:
        raise AttestError(f"{p} is not a PEM private key: {exc}") from exc
    if not isinstance(key, Priv):
        raise AttestError("signing key must be Ed25519")
    return key


def sign(payload: Dict[str, Any], private_key) -> Dict[str, Any]:
    _, serialization, _, _ = _crypto()
    body = canonical(payload)
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"schema": SCHEMA_ENVELOPE, "payload": payload, "payload_sha256": sha256_hex(body),
            "signature": {"alg": "ed25519", "key_id": key_id(raw), "public_key": _b64(raw),
                          "value": _b64(private_key.sign(DOMAIN + body))}}


@dataclass
class TrustStore:
    keys: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Optional[Path]) -> "TrustStore":
        if path is None or not Path(path).exists():
            return cls()
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise AttestError(f"cannot read trust file {path}: {exc}") from exc
        if doc.get("schema_version") != TRUST_SCHEMA or not isinstance(doc.get("keys"), list):
            raise AttestError("trust file: schema_version 1 with a keys list required")
        store = cls()
        for k in doc["keys"]:
            raw = _unb64(k["public_key"])
            if key_id(raw) != k.get("key_id"):
                raise AttestError(f"trust file: key_id does not match the public key for {k.get('key_id')!r}")
            store.keys[k["key_id"]] = k
        return store

    def trusts(self, kid: str, public_b64: str, at: datetime) -> Optional[str]:
        """None if trusted, else the reason it is not."""
        k = self.keys.get(kid)
        if k is None:
            return "signing key is not in the trust file"
        if k["public_key"] != public_b64:
            return "public key differs from the trusted key with this id"
        if k.get("revoked"):
            return "signing key is revoked"
        for name, sign_ in (("not_before", 1), ("not_after", -1)):
            if k.get(name):
                bound = datetime.fromisoformat(str(k[name]).replace("Z", "+00:00"))
                if sign_ * (at - bound).total_seconds() < 0:
                    return f"signing key is outside its {name} window"
        return None


@dataclass
class Verification:
    status: str = "INVALID"                    # VALID_TRUSTED | UNTRUSTED | INVALID | NOT_CERTIFIED | NOT_VERIFIED | CANDIDATE_DRIFT
    signature_valid: bool = False
    key_trusted: bool = False
    verdict: str = ""
    problems: List[str] = field(default_factory=list)
    checks: Dict[str, str] = field(default_factory=dict)

    @property
    def exit_code(self) -> int:
        return {"VALID_TRUSTED": exitcodes.OK, "UNTRUSTED": exitcodes.ATTESTATION_UNTRUSTED, "INVALID": exitcodes.ATTESTATION_INVALID,
                "NOT_CERTIFIED": exitcodes.NOT_CERTIFIED, "NOT_VERIFIED": exitcodes.NOT_VERIFIED,
                "CANDIDATE_DRIFT": exitcodes.CANDIDATE_DRIFT}[self.status]

    def as_dict(self) -> Dict[str, Any]:
        return {"status": self.status, "exit_code": self.exit_code, "signature_valid": self.signature_valid, "key_trusted": self.key_trusted,
                "verdict": self.verdict, "problems": self.problems, "checks": self.checks}


def _parse_time(text: Any) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else None


def verify(envelope: Any, *, trust: TrustStore, extra_trusted_public_keys: List[str], now: datetime, expect: Dict[str, str],
           forbid_caveats: List[str], recompute: Optional[Any] = None, evidence_dir: Optional[Path] = None) -> Verification:
    """Verify an envelope. ``recompute(payload) -> list[str]`` (problems) re-derives the gate set from the repository."""
    v = Verification()
    if not isinstance(envelope, dict) or envelope.get("schema") != SCHEMA_ENVELOPE or not isinstance(envelope.get("payload"), dict):
        v.problems.append("not a cdb_independent_ci_attestation/1 envelope")
        return v
    payload, sig = envelope["payload"], envelope.get("signature") or {}
    body = canonical(payload)
    if envelope.get("payload_sha256") != sha256_hex(body):
        v.problems.append("payload hash does not match the payload (tampered or re-serialised)")
        return v
    v.checks["payload_hash"] = "ok"
    try:
        InvalidSignature, _, _, Pub = _crypto()
        raw = _unb64(sig["public_key"])
        if sig.get("alg") != "ed25519" or key_id(raw) != sig.get("key_id"):
            v.problems.append("signature key_id does not match the embedded public key")
            return v
        Pub.from_public_bytes(raw).verify(_unb64(sig["value"]), DOMAIN + body)
    except (KeyError, ValueError, TypeError) as exc:
        v.problems.append(f"malformed signature block: {str(exc)[:80]}")
        return v
    except InvalidSignature:
        v.problems.append("signature does not verify")
        return v
    v.signature_valid = True
    v.checks["signature"] = "ok"

    why = trust.trusts(sig["key_id"], sig["public_key"], now)
    if why is not None and sig["public_key"] in extra_trusted_public_keys:
        why = None
    v.key_trusted = why is None
    v.checks["key_trust"] = "ok" if why is None else why

    subject = payload.get("subject") or {}
    if payload.get("schema") != SCHEMA_STATEMENT:
        v.problems.append("statement schema is not cdb_independent_ci_statement/1")
    issued, until = _parse_time(payload.get("issued_at")), _parse_time(payload.get("valid_until"))
    if issued is None or until is None:
        v.problems.append("issued_at / valid_until missing or not timezone-aware")
    else:
        if issued - CLOCK_SKEW > now:
            v.problems.append("attestation is issued in the future")
        if now > until:
            v.problems.append(f"attestation expired at {payload.get('valid_until')}")
        v.checks["validity"] = "ok" if not v.problems else "failed"
    for name, field_ in (("commit", "candidate_commit"), ("tree", "candidate_tree"), ("base", "target_baseline_commit")):
        want = expect.get(name)
        if want and subject.get(field_) != want:
            v.problems.append(f"{field_} is {subject.get(field_)!r}, expected {want!r}")
    for code in forbid_caveats:
        for c in (payload.get("aggregate") or {}).get("caveats", []):
            if c.split(":")[0] == code or c == code:
                v.problems.append(f"forbidden caveat present: {c}")
    if recompute is not None:
        v.problems.extend(recompute(payload))
    if evidence_dir is not None:
        v.problems.extend(check_evidence_dir(payload, Path(evidence_dir)))
    v.verdict = str((payload.get("aggregate") or {}).get("verdict", ""))
    if v.problems:
        v.status = "INVALID"
    elif why is not None:
        v.status = "UNTRUSTED"
        v.problems.append(why)
    elif v.verdict == "CERTIFIED":
        v.status = "VALID_TRUSTED"
    elif v.verdict in ("NOT_CERTIFIED", "NOT_VERIFIED", "CANDIDATE_DRIFT"):
        v.status = v.verdict
    else:
        v.status = "INVALID"
        v.problems.append(f"unknown verdict {v.verdict!r}")
    return v


def files_digest(root: Path) -> str:
    """Digest of every file under logs/ and artifacts/ (relative path + sha256): binds the evidence directory to the statement."""
    rows: List[List[str]] = []
    for sub in ("logs", "artifacts"):
        base = Path(root) / sub
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                if p.is_file():
                    rows.append([p.relative_to(root).as_posix(), sha256_hex(p.read_bytes())])
    return sha256_hex(canonical(rows))


def check_evidence_dir(payload: Dict[str, Any], root: Path) -> List[str]:
    problems: List[str] = []
    ev = payload.get("evidence") or {}
    f = root / "evidence.json"
    if not f.is_file():
        return [f"{f} is missing"]
    if sha256_hex(f.read_bytes()) != ev.get("evidence_sha256"):
        problems.append("evidence.json does not match the attested evidence_sha256")
    if files_digest(root) != ev.get("files_sha256"):
        problems.append("logs/artifacts do not match the attested files_sha256 (a log or artifact was altered, added or removed)")
    return problems
