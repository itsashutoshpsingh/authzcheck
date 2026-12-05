"""Render the benchmark chart from results/table.json."""
from __future__ import annotations

import json
from pathlib import Path


def main(root: str = ".") -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    root_p = Path(root)
    table = json.loads((root_p / "results" / "table.json").read_text())
    apps = table["apps"]
    labs = list(apps.keys())
    az = [apps[k]["authzcheck"]["tp"] for k in labs]
    zp = [apps[k]["zap"]["tp"] for k in labs]
    vuln = [apps[k]["n_vuln"] for k in labs]

    fig, ax = plt.subplots(figsize=(8, 4.2))
    x = range(len(labs))
    w = 0.26
    ax.bar([i - w for i in x], vuln, w, label="known vulnerable endpoints", color="#9aa4b2")
    ax.bar([i for i in x], az, w, label="authzcheck found", color="#00e5a0")
    ax.bar([i + w for i in x], zp, w, label="OWASP ZAP found", color="#ff6b6b")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labs)
    ax.set_ylabel("broken object-level authz endpoints")
    ax.set_title("Known access-control flaws found per target")
    ax.legend()
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    out = root_p / "docs" / "img" / "benchmark.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=140)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
