"""Render findings as Markdown and SARIF 2.1.0."""
from __future__ import annotations

import json
from dataclasses import asdict

from .oracle import Finding

_CLASS_DESC = {
    "object-read-crossuser": "BOLA / IDOR (read another user's object)",
    "object-write-crossuser": "IDOR write (modify another user's object)",
    "unauth-access": "Broken authentication (no session required)",
}


def to_markdown(target: str, base_url: str, findings: list[Finding]) -> str:
    out = [f"# authzcheck report: {target}", "", f"Target: `{base_url}`",
           f"Findings: **{len(findings)}**", ""]
    if not findings:
        out.append("No broken-authorization findings.")
        return "\n".join(out) + "\n"
    out += ["| Endpoint | Class | Attacker | Evidence |", "|---|---|---|---|"]
    for f in findings:
        out.append(f"| `{f.endpoint}` | {_CLASS_DESC.get(f.cls, f.cls)} | {f.attacker} | {f.reason} |")
    out += ["", "## Proof of concept", ""]
    for f in findings:
        out += [f"### {f.endpoint}  (attacker: {f.attacker})",
                f"- class: `{f.cls}`",
                f"- owner (A) status: {f.owner_status}; attacker status: {f.attacker_status}; "
                f"non-existent-id control: {f.control_status}",
                f"- request replayed: `{f.method} {f.concrete_path}` with {f.attacker}'s session",
                f"- {f.reason}", ""]
    return "\n".join(out) + "\n"


def to_sarif(target: str, findings: list[Finding]) -> dict:
    rules, results = {}, []
    for f in findings:
        rid = f.cls
        rules.setdefault(rid, {
            "id": rid,
            "shortDescription": {"text": _CLASS_DESC.get(rid, rid)},
            "defaultConfiguration": {"level": "error"},
        })
        results.append({
            "ruleId": rid,
            "level": "error",
            "message": {"text": f"{f.endpoint}: {f.reason} (attacker={f.attacker})"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.concrete_path},
            }}],
            "properties": {"endpoint": f.endpoint, "method": f.method,
                           "attacker": f.attacker, "owner_status": f.owner_status,
                           "attacker_status": f.attacker_status,
                           "control_status": f.control_status,
                           "similarity": f.similarity},
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "authzcheck", "informationUri":
                     "https://github.com/itsashutoshpsingh/authzcheck",
                     "rules": list(rules.values())}},
            "results": results,
            "properties": {"target": target},
        }],
    }


def findings_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2)
