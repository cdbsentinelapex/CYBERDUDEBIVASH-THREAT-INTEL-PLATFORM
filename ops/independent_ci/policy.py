"""Runner policy: limits, environment allowlists and attestation validity. Strict, with safe defaults; unknown keys are an error."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULTS: Dict[str, Any] = {
    "schema_version": 1,
    "limits": {
        "max_step_log_bytes": 256 * 1024 * 1024,   # a step that prints more than this is killed: NOT_VERIFIED, never a pass
        "max_total_minutes": 240,                   # whole certification; remaining gates become NOT_VERIFIED (not run)
        "timeout_scale": 1.0,                       # multiplies every declared timeout-minutes; >1 is disclosed in the attestation
        "max_timeout_scale": 3.0,
    },
    "environment": {
        "allow": ["PATH"],
        "fixed": {
            "CI": "true", "CDB_INDEPENDENT_CI": "1", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        },
        # granted ONLY to steps that run pip/npm installs; never to test steps. Values are redacted from captured logs.
        "network_passthrough": [
            "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_CERT",
        ],
    },
    "evidence": {"copy_artifact_max_bytes": 5 * 1024 * 1024, "max_listed_mutations": 200},
    "attestation": {"validity_hours": 168},
}


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    raw: Dict[str, Any]

    def get(self, *path: str) -> Any:
        node: Any = self.raw
        for p in path:
            node = node[p]
        return node

    @property
    def max_log_bytes(self) -> int:
        return int(self.get("limits", "max_step_log_bytes"))

    @property
    def max_total_seconds(self) -> float:
        return float(self.get("limits", "max_total_minutes")) * 60.0

    @property
    def scale(self) -> float:
        return float(self.get("limits", "timeout_scale"))

    @property
    def allow(self) -> List[str]:
        return list(self.get("environment", "allow"))

    @property
    def fixed(self) -> Dict[str, str]:
        return dict(self.get("environment", "fixed"))

    @property
    def network_names(self) -> List[str]:
        return list(self.get("environment", "network_passthrough"))


def _merge(base: Dict[str, Any], over: Dict[str, Any], path: str = "") -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if k not in base:
            raise PolicyError(f"unknown policy key {path + k!r}")
        if isinstance(base[k], dict) and k not in ("fixed",):
            if not isinstance(v, dict):
                raise PolicyError(f"{path + k} must be an object")
            out[k] = _merge(base[k], v, path + k + ".")
        else:
            out[k] = v
    return out


def validate(raw: Dict[str, Any]) -> None:
    lim = raw["limits"]
    if not (isinstance(lim["timeout_scale"], (int, float)) and 1.0 <= lim["timeout_scale"] <= lim["max_timeout_scale"]):
        raise PolicyError("limits.timeout_scale must be between 1.0 and limits.max_timeout_scale (timeouts may only be relaxed, boundedly)")
    for key in ("max_step_log_bytes", "max_total_minutes"):
        if not (isinstance(lim[key], (int, float)) and lim[key] > 0):
            raise PolicyError(f"limits.{key} must be positive")
    if any(not isinstance(k, str) or not isinstance(v, str) for k, v in raw["environment"]["fixed"].items()):
        raise PolicyError("environment.fixed must map strings to strings")
    if not isinstance(raw["attestation"]["validity_hours"], (int, float)) or raw["attestation"]["validity_hours"] <= 0:
        raise PolicyError("attestation.validity_hours must be positive")


def load(path: Optional[Path]) -> Policy:
    raw = copy.deepcopy(DEFAULTS)
    if path is not None:
        try:
            over = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PolicyError(f"cannot read policy {path}: {exc}") from exc
        if over.get("schema_version") != 1:
            raise PolicyError("policy schema_version must be 1")
        raw = _merge(DEFAULTS, over)
    validate(raw)
    return Policy(raw)
