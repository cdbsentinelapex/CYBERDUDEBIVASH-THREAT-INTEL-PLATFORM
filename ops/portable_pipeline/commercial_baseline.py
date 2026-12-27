"""Protected commercial baseline (release R10): no recovery artifact may carry a regressed copy of the approved commercial assets.

The public commercial website (``cdb-apex-public-showcase``) is a separate, owner-approved production architecture. Its eight HTML assets are served from the
Worker's own static bundle, which the owner deploys from the main branch with Wrangler on the Windows host. Nothing in this repository deploys it, so the only
repository-side protection possible is to make a regression *detectable and blocking* before anything is deployed or published:

* ``check_tree`` - a directory (a publication candidate's payload, a staging tree, a Wrangler asset directory);
* ``check_commit`` - a git commit (the source a Wrangler deploy or a workspace would be cut from), read through ``git`` only.

A candidate whose payload carries any protected asset whose bytes differ from the approved blob is NOT publishable (``COMMERCIAL_BASELINE_REGRESSION``), and
the existing admission default-deny refuses it. An absent asset is fine for a candidate (the intelligence publisher does not own those pages) but fatal for a
deployment source (``require_all``). The table below is the owner-approved R10 inventory; a legitimate commercial change needs a reviewed edit to it.

Read-only: no network, no Cloudflare call, no write. Hashes are Git blob SHA-1 values because that is what the approval recorded.
"""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

SCHEMA = "cdb_commercial_baseline/1"
RELEASE = "R11"                                                    # R11 promotion (owner decisions C and B); R10 stays recoverable in PREVIOUS_RELEASE
WORKER = "cdb-apex-public-showcase"
# Deployment identity. These three values are the R10 DEPLOYMENT identity and are retained unchanged because the Worker-parity guards
# (tests/test_portable_commercial_security) use MERGED_COMMIT as their reference. The R11 merge commit, tree and Worker version are not known until the
# protected authority has merged and deployed the promotion; they are recorded by a follow-up reviewed edit, never guessed. ``identity_release`` in every
# report says which release this identity belongs to.
IDENTITY_RELEASE = "R10"
MERGED_COMMIT = "91d4c53bc5fe53196277e133c18d8be02a8c0867"        # PR #1163 merged main commit (R10)
GIT_TREE = "cd91919e4ef68c2e70fee6d839216d19a411f373"
WORKER_VERSION = "0f4a7765-0d92-4bd2-b999-1cba26658039"

#: The superseded release, kept verbatim so a rollback is a data edit and so the R11 builder can still derive the staged pages from the exact R10 bytes (read from git).
PREVIOUS_RELEASE: Dict[str, Any] = {
    "release": "R10",
    "merged_commit": "91d4c53bc5fe53196277e133c18d8be02a8c0867",
    "worker_version": "0f4a7765-0d92-4bd2-b999-1cba26658039",
    "approved": {
        "public.html": "40ab253e8d637201d639665bddfd0dd9272363b9",
        "pricing.html": "94a81add407b2bcd9cd214fdf179661395ef6c53",
        "get-api-key.html": "a81a993498bba656766187f5ab004da48b1049bc",
        "contact-enterprise.html": "1f438bf1693ea065482482f1ff5f6ae78f917e38",
        "upgrade.html": "cacaf6ec5e6d86ac2fd6c3175a4e7990db5007c3",
        "login.html": "5cae8d2e7e94e83ec537a94db8aeb27ef5c2f3c8",
        "api-key-manager.html": "883395e01b3612cd85e09b6f29b68f7ac10bb6c9",
        "api-docs.html": "6d2e76f2ea9ef2b30908999b04643b14ee937857",
    },
}

#: Homepage release R12 (live public dashboard, built by scripts/build_r12_homepage.py). Pricing, the API key page and the API reference were corrected after R12 (R11_REPLACED); the other five pages stay at R11. Rollback is this blob.
HOMEPAGE_RELEASE = "R12"
PREVIOUS_HOMEPAGE = "92f5551624729f79fa45a2ab6fb85f39958b276a"

#: Pages approved since the last deployment, with the blob that is live until the next one. The release check uses it for its "before" state.
PREVIOUS_LIVE: Dict[str, str] = {"api-docs.html": "ace55df71bd16e72537e170e500fc33a68a8c2a4"}

#: The R11 blob of every page, other than the homepage, that was corrected later.
R11_REPLACED: Dict[str, str] = {"pricing.html": "141bcd7b479b01d7cb89476e571778aa55f3b13d", "get-api-key.html": "a4283d67778fb4837149082e9bca0f41e322fb17", "api-docs.html": "be8c8c41cc45d983e9e2acdd2832cc3bdaee675b"}

APPROVED: Dict[str, str] = {
    "public.html": "73cd7ad019cb33220f608bdc310899753376cd2a",
    "pricing.html": "7e99e94070ca66a3eeb42f28b4314b10abc821a0",
    "get-api-key.html": "ac96a29b974d15da078ad5d55887f87a4a1584af",
    "contact-enterprise.html": "b1a7ce6b77fc2a9231aa210a7233afd1c2c74f9e",
    "upgrade.html": "5c99aaf3f84251a48e83bb0f86fc285f57b923ac",
    "login.html": "08a3758211d245b6ae4b74a91975d97a0ad830a3",
    "api-key-manager.html": "9fc78f0ee0d32069b45b714c5e1c8b0c05cf4d12",
    "api-docs.html": "46ebbcb395d5ad7a25081926e35bc9623e2fb858",
}
MAX_BYTES = 8 * 1024 * 1024


def blob_sha1(data: bytes) -> str:
    """The Git blob object id of ``data`` (what ``git hash-object`` prints)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def matches(data: bytes, approved: str) -> bool:
    """True for the approved bytes, or the same text checked out with CRLF line endings (a Windows ``autocrlf`` working copy)."""
    return blob_sha1(data) == approved or blob_sha1(data.replace(b"\r\n", b"\n")) == approved


def _report(rows: List[Dict[str, Any]], require_all: bool, source: Dict[str, Any]) -> Dict[str, Any]:
    violations = sorted({"PROTECTED_ASSET_REGRESSED" for r in rows if r["status"] in ("REGRESSED", "UNREADABLE")}
                        | ({"PROTECTED_ASSET_MISSING"} if require_all and any(r["status"] == "ABSENT" for r in rows) else set()))
    return {"schema": SCHEMA, "release": RELEASE, "worker": WORKER, "merged_commit": MERGED_COMMIT, "identity_release": IDENTITY_RELEASE, "source": source, "require_all": require_all,
            "ok": not violations, "violations": violations, "assets": rows,
            "regressed": sorted(r["path"] for r in rows if r["status"] in ("REGRESSED", "UNREADABLE")),
            "absent": sorted(r["path"] for r in rows if r["status"] == "ABSENT"), "checked": sum(1 for r in rows if r["status"] != "ABSENT"),
            "published": False,
            "note": "read-only evidence: nothing was deployed, published or modified; a legitimate commercial change needs its own reviewed update of the approved table"}


def check_tree(root: Path, *, require_all: bool = False, approved: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Compare every protected asset present directly under ``root`` with its approved blob."""
    root = Path(root)
    table = dict(approved if approved is not None else APPROVED)
    rows: List[Dict[str, Any]] = []
    for rel, want in sorted(table.items()):
        p = root / rel
        if not p.exists() and not p.is_symlink():
            rows.append({"path": rel, "status": "ABSENT", "approved": want, "observed": None})
            continue
        try:
            if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
                rows.append({"path": rel, "status": "UNREADABLE", "approved": want, "observed": None, "detail": "not a regular file of acceptable size"})
                continue
            data = p.read_bytes()
        except OSError:
            rows.append({"path": rel, "status": "UNREADABLE", "approved": want, "observed": None, "detail": "unreadable"})
            continue
        ok = matches(data, want)
        rows.append({"path": rel, "status": "MATCH" if ok else "REGRESSED", "approved": want, "observed": blob_sha1(data)})
    return _report(rows, require_all, {"kind": "tree", "root_name": root.name})


def check_commit(repo: Path, ref: str, *, require_all: bool = True, approved: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Compare every protected asset in the tree of ``ref`` with its approved blob, using git only (no checkout, no write)."""
    table = dict(approved if approved is not None else APPROVED)
    if not ref or ref.startswith("-"):
        raise ValueError("ref must be a commit-ish, not an option")

    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=60)

    head = git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if head.returncode != 0:
        raise ValueError(f"ref {ref!r} does not resolve to a commit in this repository")
    rows: List[Dict[str, Any]] = []
    for rel, want in sorted(table.items()):
        r = git("rev-parse", "--verify", "--quiet", f"{ref}:{rel}")
        got = r.stdout.strip() if r.returncode == 0 else None
        if got is None:
            rows.append({"path": rel, "status": "ABSENT", "approved": want, "observed": None})
        else:
            rows.append({"path": rel, "status": "MATCH" if got == want else "REGRESSED", "approved": want, "observed": got})
    return _report(rows, require_all, {"kind": "commit", "commit": head.stdout.strip()})
