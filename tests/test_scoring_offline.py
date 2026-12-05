"""The published table must follow from the committed findings and ZAP reports."""
import json
from pathlib import Path

from authzcheck.score import run_benchmark

ROOT = Path(__file__).resolve().parent.parent


def test_offline_rescore_matches_committed_table():
    committed = json.loads((ROOT / "results" / "table.json").read_text())
    recomputed = run_benchmark(str(ROOT), list(committed["apps"].keys()), live=False)
    assert recomputed["totals"] == committed["totals"]
    assert recomputed["recall_precision"] == committed["recall_precision"]
