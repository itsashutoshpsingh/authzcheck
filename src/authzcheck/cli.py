"""authzcheck command line: scan one target, or score the benchmark."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import report
from .engine import Engine, Scenario


def _scan(scenario_path: str, out_dir: str | None) -> list:
    sc = Scenario.load(scenario_path)
    eng = Engine(sc, verify=getattr(sc, "verify", True))
    findings = eng.scan()
    if out_dir:
        d = Path(out_dir)
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{sc.name}.md").write_text(report.to_markdown(sc.name, sc.base_url, findings))
        (d / f"{sc.name}.sarif").write_text(json.dumps(report.to_sarif(sc.name, findings), indent=2))
        (d / f"{sc.name}.findings.json").write_text(report.findings_json(findings))
        (d / f"{sc.name}.transcript.json").write_text(json.dumps(eng.transcript, indent=2))
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="authzcheck")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan one target from a scenario file")
    s.add_argument("scenario")
    s.add_argument("-o", "--out", default=None, help="write md/sarif/json here")

    sc = sub.add_parser("score", help="run the benchmark and score vs ground truth")
    sc.add_argument("--labs", nargs="+", default=["vampi", "juiceshop", "crapi"])
    sc.add_argument("--root", default=".")
    sc.add_argument("--offline", action="store_true", help="rescore committed findings, no live scan")

    args = ap.parse_args(argv)
    if args.cmd == "scan":
        findings = _scan(args.scenario, args.out)
        print(report.to_markdown("target", "", findings))
        return 0
    if args.cmd == "score":
        from .score import run_benchmark
        run_benchmark(args.root, args.labs, live=not args.offline)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
