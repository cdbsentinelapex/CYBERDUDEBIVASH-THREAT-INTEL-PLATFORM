"""Artifact safety scan for a publication candidate (default-deny).

A candidate payload is *public* content: nothing in it may be a credential, a link/special file, a path that escapes the public
root, a file type the site never serves, or JSON that a consumer could parse two ways. Findings carry the path and a code, never the
matched text (so a leaked secret is not re-leaked through evidence).
"""
from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List

from .util import strict_loads

ALLOWED_EXT = frozenset({".json", ".ndjson", ".html", ".htm", ".xml", ".txt", ".csv", ".md", ".svg", ".png", ".jpg", ".jpeg", ".webp",
                         ".ico", ".css", ".js", ".pdf", ".webmanifest"})
TEXT_EXT = frozenset({".json", ".ndjson", ".html", ".htm", ".xml", ".txt", ".csv", ".md", ".svg", ".css", ".js", ".webmanifest"})
WINDOWS_RESERVED = frozenset({"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))})

SECRET_PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "bearer_header": re.compile(r"(?i)\bauthorization\s*[:=]\s*[\"']?bearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    "cloudflare_token": re.compile(r"(?i)cloudflare[_ -]?(?:api[_ -]?)?(?:token|key)[\"'\s:=]+[A-Za-z0-9_-]{35,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "llm_api_key": re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{32,}\b"),
    "stripe_live_key": re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
}
MAX_SCAN_BYTES = 8 * 1024 * 1024


def check_path(rel: str) -> str:
    """'' when the relative public path is acceptable, else a violation code."""
    if not rel or "\x00" in rel or "\\" in rel or ":" in rel or rel.startswith("/"):
        return "PATH_UNSAFE"
    parts = PurePosixPath(rel).parts
    if any(p in ("..", ".", "") for p in parts) or len(rel) > 240:
        return "PATH_UNSAFE"
    if any(p.split(".")[0].lower() in WINDOWS_RESERVED for p in parts):
        return "PATH_RESERVED_NAME"
    dotted = [p for p in parts if p.startswith(".")]
    if dotted and rel != ".nojekyll" and not (parts[0] == ".well-known" and len(dotted) == 1):
        return "HIDDEN_FILE"                      # .env, .git, .npmrc ... only .nojekyll and .well-known/<non-hidden> may be public
    return ""


def scan_tree(root: Path, *, max_files: int = 60000, max_total_bytes: int = 2 * 1024 ** 3, max_file_bytes: int = 64 * 1024 ** 2) -> Dict[str, Any]:
    root = Path(root)
    violations: List[Dict[str, str]] = []
    files = total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for d in list(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                violations.append({"path": (Path(dirpath) / d).relative_to(root).as_posix(), "code": "SYMLINK"})
                dirnames.remove(d)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if os.path.islink(p) or not p.is_file():
                violations.append({"path": rel, "code": "SYMLINK" if os.path.islink(p) else "SPECIAL_FILE"})
                continue
            files += 1
            size = p.stat().st_size
            total += size
            if files > max_files:
                violations.append({"path": rel, "code": "TOO_MANY_FILES"})
                break
            code = check_path(rel)
            ext = p.suffix.lower()
            if code:
                violations.append({"path": rel, "code": code})
            elif ext not in ALLOWED_EXT and rel != ".nojekyll":
                violations.append({"path": rel, "code": "EXT_NOT_ALLOWED"})
            if size > max_file_bytes:
                violations.append({"path": rel, "code": "TOO_LARGE"})
                continue
            if ext in TEXT_EXT:
                raw = p.read_bytes()[:MAX_SCAN_BYTES]
                text = raw.decode("utf-8", "replace")
                for name, pat in SECRET_PATTERNS.items():
                    if pat.search(text):
                        violations.append({"path": rel, "code": f"SECRET_PATTERN:{name}"})
                if ext in (".json", ".webmanifest") and size <= MAX_SCAN_BYTES:
                    try:
                        strict_loads(raw)
                    except (ValueError, UnicodeDecodeError):
                        violations.append({"path": rel, "code": "INVALID_JSON"})
    if total > max_total_bytes:
        violations.append({"path": ".", "code": "TOO_LARGE_TOTAL"})
    return {"files": files, "bytes": total, "violations": violations, "ok": not violations}
