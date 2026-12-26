#!/usr/bin/env python3
"""Report text built only from what an advisory record holds: summary, technical analysis and ATT&CK sections.

These sections used to come from sentence templates chosen by severity or weakness class. Such sentences say things that no source
says ("highly likely within 7 days", a web shell for every command injection). Here every statement is a recorded value, the
source's own words, or a general check that is worded as a check. Something that is not recorded is named as not recorded.
"""
from __future__ import annotations

import html
import re
from typing import Any

import attack_evidence
import dossier_integrity as _di

VECTOR = (   # CVSS v3 base metric, label, meaning of each value
    ("AV", "Reachable from", {"N": "A network, including the internet", "A": "The same local network", "L": "The affected system itself", "P": "Physical access to the device"}),
    ("AC", "Attack complexity", {"L": "Low", "H": "High: conditions outside the attacker's control must be met"}),
    ("PR", "Access needed first", {"N": "None", "L": "An ordinary account or basic access", "H": "Administrator-level access"}),
    ("UI", "Action by a user", {"N": "Not needed", "R": "Needed"}),
    ("C", "Effect on confidentiality", {"N": "None", "L": "Limited", "H": "High"}),
    ("I", "Effect on integrity", {"N": "None", "L": "Limited", "H": "High"}),
    ("A", "Effect on availability", {"N": "None", "L": "Limited", "H": "High"}),
)
NOT_OBSERVED = "They describe what an attacker could do with the reported weakness. They are not observed attacker activity."
NO_EVIDENCE = "Listed on the record. The record does not say which part of the source supports it."


def _h(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _row(label: str, value: str) -> str:
    return f"<div class='kv-key'>{_h(label)}</div><div class='kv-val'>{_h(value)}</div>"


def excerpt(text: Any, limit: int = 900) -> str:
    """The start of the source text, cut between words."""
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", str(text or ""))).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " ..."


def exploitation(kev: bool, epss: Any, vulnerability: bool = True) -> str:
    """What is known about exploitation. EPSS is a percentage."""
    if kev:
        known = "CISA lists this vulnerability as known to be exploited (KEV catalog). That does not show that your systems were attacked."
    elif vulnerability:
        known = "CISA KEV listing not verified in this advisory record. That does not prove that nobody exploits the vulnerability. Check the current CISA catalog."
    else:
        return ""
    if epss is None:
        return known + " No verified EPSS probability is recorded."
    return known + f" FIRST.org's EPSS model gives a {float(epss):.2f}% probability of exploitation activity in the next 30 days. This is not a prediction for your systems."


def techniques(item: dict, recorded: list) -> list[dict]:
    """Techniques that the advisory's own words or CVSS vector support, then the other ones on the record. None is made up from a weakness class."""
    out, seen = [], set()
    for entry in attack_evidence.techniques(item) + list(recorded or []):
        by_id = tid = _di.canonical_technique_id(_di.technique_id_of(entry))
        if not tid:                                       # the record gives an official name only: shown by name, as before
            tid = next(iter(_di.resolve_technique_name(_di.technique_id_of(entry))["ids"]), None)
        if not tid or tid in seen:
            continue
        seen.add(tid)
        official = _di.validate_technique(tid)
        if official["status"] != "VALID":
            continue
        own = isinstance(entry, dict) and entry.get("mapping_method") == attack_evidence.METHOD
        out.append({"id": by_id or "", "technique_id": by_id or "", "name": official["name"],
                    "tactic": " / ".join(t.replace("-", " ").title().replace(" And ", " and ") for t in official.get("tactics") or []),
                    "justification": entry["justification"] if own else NO_EVIDENCE, "evidence": entry["evidence"] if own else ""})
    return out


def summary_html(item: dict, *, cvss: Any, epss: Any, kev: bool, techniques_count: int, ioc_count: int, ioc_validated: int) -> str:
    vulnerability = _di.is_vulnerability_record(item)
    risk = item.get("risk_score")
    facts = "".join(_row(label, value) for label, value in (
        ("APEX risk score", f"{risk}/10" if risk else "Not recorded"), ("CVSS", cvss if cvss is not None else "Not recorded"),
        ("EPSS (30 days)", f"{epss}%" if epss is not None else "Not recorded"), ("CISA KEV", "KEV CONFIRMED" if kev else "Not verified"),
        ("Recorded detail", f"{techniques_count} TTPs / {ioc_count} IOC obs. ({ioc_validated} validated)")))
    words = excerpt(item.get("description"))
    source = f"<p><strong>In the source's words:</strong> &ldquo;{_h(words)}&rdquo;</p>" if words else "<p>The source gives no description beyond the title.</p>"
    known = exploitation(kev, epss, vulnerability)
    todo = ("Compare the affected versions with your own inventory. Apply the vendor's fix or workaround where you are affected, under your own change process."
            if vulnerability else "Check the original source and whether the reported activity concerns your systems, accounts or suppliers.")
    return (f"<div class='kv' style='margin:16px 0'>{facts}</div>{source}" + (f"<p><strong>Exploitation:</strong> {_h(known)}</p>" if known else "")
            + f"<p><strong>What to do:</strong> {_h(todo)}</p>")


def technical_html(item: dict, *, ioc_count: int, ioc_validated: int) -> str:
    vector = attack_evidence.vector(item)
    if vector:
        rows = "".join(_row(label, names.get(vector.get(key), "Not recorded")) for key, label, names in VECTOR)
        body = f"<p>From the published CVSS vector:</p><div class='kv' style='margin-bottom:16px'>{rows}</div>"
    elif _di.is_vulnerability_record(item):
        body = "<p>No verified CVSS vector is recorded, so this report does not state how the weakness is reached or what it affects beyond the source's own words.</p>"
    else:
        body = "<p>This record is not a vulnerability entry. It has no CVSS details.</p>"
    weakness = item.get("cwe_ids") or item.get("cwe_id") or item.get("cwe")
    if weakness:
        body += f"<p><strong>Weakness type:</strong> {_h(', '.join(map(str, weakness)) if isinstance(weakness, (list, tuple)) else weakness)}</p>"
    stated = _di.source_stated_conditions(item)
    if stated:
        body += f"<p><strong>Conditions stated by the source:</strong> &ldquo;{_h('; '.join(stated))}&rdquo;</p>"
    return body + (f"<p><strong>Indicators:</strong> {_h(_di.ioc_count_phrase(ioc_count, ioc_validated))}. "
                   "A search without matches does not rule out compromise.</p>")


def techniques_html(entries: list[dict]) -> str:
    if not entries:
        return "<p>No MITRE ATT&amp;CK technique is mapped. The record gives no clear basis for one.</p>"
    release = _h(_di.attack_dataset_pin().get("attack_release"))
    link = "<a href='https://attack.mitre.org/techniques/{0}/' target='_blank' rel='noopener' style='color:var(--accent2);font-family:monospace'>{1}</a>"
    rows = "".join(
        "<li style='margin-bottom:12px'>" + (link.format(_h(t["id"].replace(".", "/")), _h(t["id"])) + " " if t["id"] else "")
        + f"<strong>{_h(t['name'])}</strong> ({_h(t['tactic'])})<br><span style='font-size:0.88em'>{_h(t['justification'])}"
        + (f" Based on: <span style='overflow-wrap:anywhere'>&ldquo;{_h(t['evidence'])}&rdquo;</span>" if t["evidence"] else "") + "</span></li>"
        for t in entries[:30])
    count = len(entries)
    return (f"<p><strong>{count} technique{'s' if count != 1 else ''}</strong> from MITRE ATT&amp;CK {release}, inferred by automated rules. {NOT_OBSERVED}</p>"
            f"<ul>{rows}</ul>")
