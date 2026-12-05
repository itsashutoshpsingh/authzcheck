"""Run the benchmark: scan each target with authzcheck, parse the OWASP ZAP
report for the same target, and score both against data/ground_truth.yml at the
endpoint level. Writes results/table.md, results/table.json, results/per_endpoint.csv.

An endpoint counts as *detected* by authzcheck if authzcheck raised any finding on
it, and by ZAP if ZAP raised an access-control alert whose URL maps to it. Every
figure here comes from these files.
"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

import yaml

from . import report
from .engine import Engine, Scenario

# ZAP alert names / CWEs that denote a broken-access-control / auth finding.
ZAP_AC_CWES = {284, 285, 639, 566, 862, 863, 287, 306}
ZAP_AC_PAT = re.compile(r"(authori[sz]|access control|idor|bola|insecure direct|"
                        r"privilege|forced brows)", re.I)


def _norm(path: str) -> str:
    """Normalise a concrete URL path to the templated endpoint path by replacing
    path segments that look like ids with {}. Used to map ZAP URLs to endpoints."""
    return path


def load_ground_truth(root: str) -> dict:
    return yaml.safe_load((Path(root) / "data" / "ground_truth.yml").read_text())


def zap_ac_endpoints(zap_json: Path) -> list[dict]:
    """Return the list of (url, alert) ZAP access-control alerts in a report."""
    if not zap_json.exists():
        return []
    d = json.loads(zap_json.read_text())
    hits = []
    for site in d.get("site", []):
        for a in site.get("alerts", []):
            cwe = int(a.get("cweid", -1))
            if cwe in ZAP_AC_CWES or ZAP_AC_PAT.search(a.get("alert", "")):
                for inst in a.get("instances", [{}]):
                    hits.append({"alert": a["alert"], "cwe": cwe,
                                 "url": inst.get("uri", "")})
    return hits


def _endpoint_matches_url(endpoint: str, url: str) -> bool:
    # endpoint "GET /a/{id}/b" -> regex against the url path
    method, _, path = endpoint.partition(" ")
    rx = "^" + re.sub(r"\{[^}]+\}", r"[^/]+", re.escape(path).replace(r"\{", "{").replace(r"\}", "}")) + "$"
    rx = re.sub(r"\\\{[^}]+\\\}", r"[^/]+", rx)
    try:
        from urllib.parse import urlparse
        p = urlparse(url).path
        return re.match(rx, p) is not None
    except re.error:
        return False


def run_benchmark(root: str, labs: list[str], live: bool = True) -> dict:
    root_p = Path(root)
    gt = load_ground_truth(root)
    results_dir = root_p / "results"
    raw_dir = results_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    per_endpoint = []
    totals = {t: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for t in ("authzcheck", "zap")}
    app_summ = {}

    for lab in labs:
        scen = Scenario.load(str(root_p / "lab" / lab / "scenario.yml"))
        if live:
            eng = Engine(scen, verify=getattr(scen, "verify", True))
            findings = eng.scan()
            (raw_dir / f"{lab}.findings.json").write_text(report.findings_json(findings))
            (raw_dir / f"{lab}.transcript.json").write_text(json.dumps(eng.transcript, indent=2))
            (results_dir / f"{lab}.md").write_text(report.to_markdown(lab, scen.base_url, findings))
            (results_dir / f"{lab}.sarif").write_text(json.dumps(report.to_sarif(lab, findings), indent=2))
            flagged = {f.endpoint for f in findings}
        else:
            committed = json.loads((raw_dir / f"{lab}.findings.json").read_text())
            flagged = {f["endpoint"] for f in committed}
        zap_hits = zap_ac_endpoints(raw_dir / f"{lab}_zap.json")
        gt_eps = gt[lab]["endpoints"]
        app_summ[lab] = {"authzcheck": {"tp": 0, "fp": 0, "fn": 0, "tn": 0},
                         "zap": {"tp": 0, "fp": 0, "fn": 0, "tn": 0},
                         "n_vuln": 0, "n_safe": 0}
        for ep in gt_eps:
            vuln = ep["label"] == "vulnerable"
            app_summ[lab]["n_vuln"] += vuln
            app_summ[lab]["n_safe"] += (not vuln)
            az = ep["endpoint"] in flagged
            zp = any(_endpoint_matches_url(ep["endpoint"], h["url"]) for h in zap_hits)
            for tool, det in (("authzcheck", az), ("zap", zp)):
                cat = ("tp" if det else "fn") if vuln else ("fp" if det else "tn")
                app_summ[lab][tool][cat] += 1
                totals[tool][cat] += 1
            per_endpoint.append({"app": lab, "endpoint": ep["endpoint"],
                                 "label": ep["label"], "class": ep.get("cls", ""),
                                 "authzcheck": "detected" if az else "missed",
                                 "zap": "detected" if zp else "missed"})

    # write per-endpoint csv
    with (results_dir / "per_endpoint.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["app", "endpoint", "label", "class",
                                           "authzcheck", "zap"])
        w.writeheader()
        w.writerows(per_endpoint)

    def rate(d):
        tp, fn, fp = d["tp"], d["fn"], d["fp"]
        recall = tp / (tp + fn) if (tp + fn) else None
        precision = tp / (tp + fp) if (tp + fp) else None
        return recall, precision

    table = {"ground_truth_file": "data/ground_truth.yml", "apps": app_summ,
             "totals": totals,
             "recall_precision": {t: {"recall": rate(totals[t])[0],
                                      "precision": rate(totals[t])[1]} for t in totals}}
    (results_dir / "table.json").write_text(json.dumps(table, indent=2))

    # markdown table
    md = ["# Benchmark: broken object-level authorization",
          "",
          "Known access-control flaws found, per target "
          "([`results/per_endpoint.csv`](per_endpoint.csv), "
          "ground truth in [`data/ground_truth.yml`](../data/ground_truth.yml)).",
          "",
          ("| Target | Vulnerable endpoints | authzcheck found | OWASP ZAP found "
           "| Safe endpoints | authzcheck false alarms | ZAP false alarms |"),
          "|---|---|---|---|---|---|---|"]
    for lab in labs:
        a = app_summ[lab]
        md.append(f"| {lab} | {a['n_vuln']} | {a['authzcheck']['tp']} | {a['zap']['tp']} | "
                  f"{a['n_safe']} | {a['authzcheck']['fp']} | {a['zap']['fp']} |")
    T = totals
    md.append(f"| **all** | **{T['authzcheck']['tp']+T['authzcheck']['fn']}** | "
              f"**{T['authzcheck']['tp']}** | **{T['zap']['tp']}** | "
              f"**{T['authzcheck']['tn']+T['authzcheck']['fp']}** | "
              f"**{T['authzcheck']['fp']}** | **{T['zap']['fp']}** |")
    rc_a, pr_a = rate(T["authzcheck"])
    rc_z, pr_z = rate(T["zap"])
    md += ["",
           f"authzcheck: recall {rc_a:.0%} ({T['authzcheck']['tp']}/"
           f"{T['authzcheck']['tp']+T['authzcheck']['fn']} vulnerable endpoints), "
           f"{T['authzcheck']['fp']} false alarms on "
           f"{T['authzcheck']['tn']+T['authzcheck']['fp']} safe endpoints.",
           f"OWASP ZAP automated scan: recall {rc_z:.0%} "
           f"({T['zap']['tp']}/{T['zap']['tp']+T['zap']['fn']}).", ""]
    (results_dir / "table.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    return table
