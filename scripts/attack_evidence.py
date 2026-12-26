#!/usr/bin/env python3
"""MITRE ATT&CK techniques for collected advisories, only where the advisory's own words or its official CVSS vector support one.

Every technique is an analyst inference: what an attacker could do with the weakness, not behaviour that a source reported.
Each entry says so and gives the words it rests on. An advisory without a clear basis gets no technique.

Names and tactics come from the platform's pinned ATT&CK release (dossier_integrity). If that release cannot be verified, nothing is
mapped. The rules here are stricter than those of apex_mitre_attack_engine and attack_mapping_validator, which also match single
words: "server-side" there means lateral movement, "email" means phishing, and "rce" is found inside "resource".
"""
from __future__ import annotations

import importlib.util
import re
from functools import lru_cache
from pathlib import Path

RELEASE = Path(__file__).resolve().parents[1] / "data" / "attck"   # delivered together with this file
METHOD = "advisory_text_and_cvss_v1"
FIELDS = ("attck_techniques", "attck_technique_ids")   # not ttps or mitre_techniques: those mark rows with full analysis
DENIED = re.compile(r"\b(?:not|no|without|cannot|never|prevents?|rather than)\b[^.;]{0,30}$", re.I)
BEFORE, AFTER = re.compile(r"(?:^|(?<=\s))[^\n]{0,60}$"), re.compile(r"[^\n]{0,60}(?=\s|$)")   # whole words
RADIO = re.compile(r"\bbluetooth\b|\bBLE\b|\bwi-?fi range\b", re.I)    # rated as a network attack, but not reachable from the internet


def _exposed(v: dict) -> bool:                         # reachable over a network, no login, nobody has to be tricked, and more than an outage
    return v.get("AV") == "N" and v.get("PR") == "N" and v.get("UI") == "N" and (v.get("C") != "N" or v.get("I") != "N")


# technique, what must be in the text, what the CVSS vector must say ({} when there is none), what an attacker could do
RULES = (
    ("T1190", None, _exposed, "The official CVSS vector rates this as exploitable over a network, without a login and without user interaction. An attacker could use it against an affected system that is reachable from the internet."),
    ("T1059", r"command injection|inject(?:ion of)? (?:arbitrary )?(?:os |operating system |shell |system )?commands|(?:arbitrary|remote) (?:os |operating system |shell |system |root )?commands?(?: execution)?\b|code injection|\beval injection|template injection",
     lambda v: v.get("I") != "N", "An attacker could run commands or script code on the affected system."),
    ("T1059.007", r"cross[- ]site scripting|\bxss\b", lambda v: True, "An attacker could run JavaScript in the browser of someone who uses the affected site."),
    ("T1083", r"(?:path|directory) traversal|local file inclusion", lambda v: v.get("C") in ("L", "H"), "An attacker could reach files and folders outside the intended location."),
    ("T1068", r"privilege escalation|(?:escalat|elevat)\w* (?:of |their |his |local |its )?privileges?|gain (?:root|system|administrator) (?:access|privileges)",
     lambda v: not v or v.get("AV") == "L" or v.get("PR") in ("L", "H"), "An attacker who already has limited access could gain higher privileges."),
    ("T1203", r"(?:crafted|malicious|specially[- ]crafted) (?:\w+ ){0,3}?(?:files?|documents?|images?|pdf|fonts?|archives?|projects?)\b",
     lambda v: v.get("UI") == "R" and v.get("C") == "H" and v.get("I") == "H", "An attacker could run code when someone opens a prepared file."),
    ("T1499.004", r"denial[- ]of[- ]service|\bre?dos\b", lambda v: v.get("AV") == "N" and v.get("A") == "H", "An attacker could make the affected application or system unavailable."),
    ("T1552.001", r"hard-?coded (?:\w+ ){0,3}?(?:credentials?|passwords?|secrets?|keys?|tokens?)|(?:credentials?|passwords?|secrets?|tokens?) (?:are |is )?stored in (?:plain ?text|cleartext)", lambda v: True, "An attacker could find and use credentials that are stored in the software or its files."),
    ("T1078.001", r"default (?:admin(?:istrator)? |root )?(?:credentials|passwords?|accounts?)\b", lambda v: True, "An attacker could sign in with an account or password that ships with the product."),
    ("T1110", r"brute[- ]forc\w*", lambda v: True, "An attacker could guess credentials or codes by trying many values."),
    ("T1557", r"(?:(?:man|machine|adversary)[- ]in[- ]the[- ]middle|\bmitm)\W{1,3}(?:\w+\W{1,3})?attack", lambda v: True, "An attacker positioned on the network path could read or change traffic."),
    ("T1195.002", r"malicious (?:npm |pypi |python |nuget |rubygems )?packages?\b|typosquat\w*|supply[- ]chain (?:attack|compromise)", lambda v: not v, "An attacker could reach victims through a tampered or look-alike software package."),
)


def vector(item: dict) -> dict:
    from severity_epss_truth import verified_cvss
    return dict(p.split(":", 1) for p in str(item["cvss_vector"]).split("/")[1:]) if item.get("cvss_vector") and verified_cvss(item) is not None else {}


def words(text: str, pattern: str) -> str | None:
    """The first match that the text does not deny, with the words around it."""
    for m in re.finditer(pattern, text, re.I):
        if not DENIED.search(text[max(0, m.start() - 40):m.start()]):
            part = (BEFORE.search(text[:m.start()]) or [""])[0] + m[0] + (AFTER.match(text[m.end():]) or [""])[0]
            return re.sub(r"\s+", " ", part).strip()
    return None


@lru_cache(maxsize=1)
def authority():
    """The platform's ATT&CK check, reading the release next to this file. Its own instance, so the publisher's use of the module is unaffected."""
    spec = importlib.util.find_spec("dossier_integrity")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ATTACK_DATASET_PATH, module.ATTACK_PIN_PATH = RELEASE / "enterprise-attack.json", RELEASE / "attack_release_pin.json"
    return module


def techniques(item: dict) -> list[dict]:
    text, cvss, out = f"{item.get('title') or ''}\n{item.get('description') or ''}", vector(item), []
    for tid, pattern, fits, meaning in RULES:
        if not fits(cvss) or tid == "T1190" and RADIO.search(text):
            continue
        basis = words(text, pattern) if pattern else str(item["cvss_vector"])
        official = authority().validate_technique(tid)
        if not basis or official["status"] != "VALID":
            continue
        out.append({"id": tid, "name": official["name"], "tactic": " / ".join(t.replace("-", " ").title().replace(" And ", " and ") for t in official["tactics"]),
                    "evidence_state": "ANALYST_INFERENCE", "behavior_status": "HYPOTHESIS_NOT_OBSERVED", "justification": meaning,
                    "evidence": basis, "attack_release": authority().attack_dataset_pin()["attack_release"], "mapping_method": METHOD})
    return out


def ours(item: dict) -> bool:
    return any(isinstance(t, dict) and t.get("mapping_method") == METHOD for t in item.get("attck_techniques") or [])


def map_item(item: dict) -> bool:
    """Write the techniques into one advisory, in place. A mapping from elsewhere is left alone. True when something changed."""
    old = [item.get(f) for f in FIELDS]
    if any(old) and not ours(item):
        return False
    found = techniques(item)
    for field, value in zip(FIELDS, (found, [t["id"] for t in found])):
        if found:
            item[field] = value
        elif any(old):
            item.pop(field, None)
    return bool(found or any(old)) and old != [item.get(f) for f in FIELDS]
