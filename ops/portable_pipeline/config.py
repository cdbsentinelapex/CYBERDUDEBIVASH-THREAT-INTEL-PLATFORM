"""Pipeline configuration: strict (unknown keys are errors), layered (built-in defaults < config file < explicit overrides)."""
from __future__ import annotations

import copy
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, Dict, Optional

from .admission import AdmissionConfig
from .candidate import CandidateConfig
from .collect import CollectConfig
from .limits import Limits
from .slots import DEFAULTS as SLOT_DEFAULTS
from .util import strict_load

SECTIONS = ("slots", "collect", "limits", "ingest", "candidate", "admission")


@dataclass
class IngestPolicy:
    max_attempts_per_slot: int = 3
    require_warm_state: bool = True         # a run with no prior state would replace the public feed with a tiny one
    shrink_tolerance_items: int = 0         # post-run manifest may not be smaller than the seeded one by more than this
    allow_synthetic_workspace: bool = False  # test/selftest fixtures only; production state is never built from one
    nvd_api_key_env: str = "NVD_API_KEY"    # NAME of the environment variable; the value is never written anywhere

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "IngestPolicy":
        d = dict(d or {})
        extra = set(d) - {f.name for f in fields(cls)}
        if extra:
            raise ValueError(f"ingest: unknown keys {sorted(extra)}")
        p = cls(**d)
        if p.max_attempts_per_slot < 1 or p.shrink_tolerance_items < 0:
            raise ValueError("ingest: max_attempts_per_slot must be >= 1 and shrink_tolerance_items >= 0")
        return p


@dataclass
class Config:
    slots: Dict[str, Any]
    collect: CollectConfig
    limits: Limits
    ingest: IngestPolicy
    candidate: CandidateConfig
    admission: AdmissionConfig
    raw: Dict[str, Any]

    def budget_problems(self) -> list:
        """Cross-section consistency: the worst case of the configured stages must fit inside the process ceiling, and the ceiling
        inside the build deadline - otherwise the watchdog (not the stages) decides outcomes and nothing is recoverable."""
        c = self.collect
        worst = c.stage_timeout_s + (c.nvd.get("max_wall_seconds", 900) if c.nvd_enabled else 0) + (c.enrichment_timeout_s if c.epss_enrichment else 0) + 60
        problems = []
        if worst > self.limits.wall_clock_s:
            problems.append(f"worst-case stage time {worst:.0f}s exceeds limits.wall_clock_s={self.limits.wall_clock_s}s")
        if self.limits.wall_clock_s > self.slots["build_deadline_minutes"] * 60:
            problems.append(f"limits.wall_clock_s={self.limits.wall_clock_s}s exceeds slots.build_deadline_minutes={self.slots['build_deadline_minutes']}")
        return problems

    @classmethod
    def build(cls, doc: Optional[Dict[str, Any]] = None) -> "Config":
        doc = copy.deepcopy(doc or {})
        extra = set(doc) - set(SECTIONS) - {"_comment", "schema"}
        if extra:
            raise ValueError(f"config: unknown sections {sorted(extra)}")
        slots = dict(doc.get("slots") or {})
        bad = set(slots) - set(SLOT_DEFAULTS)
        if bad:
            raise ValueError(f"slots: unknown keys {sorted(bad)}")
        return cls({**SLOT_DEFAULTS, **slots}, CollectConfig.from_dict(doc.get("collect")), Limits.from_dict(doc.get("limits")),
                   IngestPolicy.from_dict(doc.get("ingest")), CandidateConfig.from_dict(doc.get("candidate")),
                   AdmissionConfig.from_dict(doc.get("admission")), doc)


def load(path: Optional[Path]) -> Config:
    if path is None:
        return Config.build({})
    doc = strict_load(Path(path))
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: config must be a JSON object")
    return Config.build(doc)
