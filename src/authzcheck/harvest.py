"""Harvest concrete identifier values from an actor's responses, and measure
similarity between two response bodies."""
from __future__ import annotations

import re
from typing import Any

# field names that commonly carry an object identifier
ID_HINT = re.compile(r"(^|_)(id|uuid|guid|number|no|vin|slug|key|token|hash)$", re.I)


def harvest_values(obj: Any, out: dict[str, set], path: str = "") -> None:
    """Collect scalar leaf values keyed by their field name. Mutates `out`."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                harvest_values(v, out, k)
            elif isinstance(v, (str, int)) and not isinstance(v, bool):
                out.setdefault(k, set()).add(str(v))
    elif isinstance(obj, list):
        for item in obj:
            harvest_values(item, out, path)


def id_candidates(values: dict[str, set]) -> dict[str, list[str]]:
    """Field name -> list of values, restricted to id-looking fields and kept
    short (ids, not free text)."""
    out: dict[str, list[str]] = {}
    for field, vals in values.items():
        if ID_HINT.search(field):
            good = [v for v in vals if 0 < len(v) <= 80 and "\n" not in v]
            if good:
                out[field] = sorted(good)
    return out


def _flatten(obj: Any, prefix: str = "") -> set[str]:
    """Flatten a JSON value into a set of 'key=value' leaf strings (list index
    dropped so order/length does not matter)."""
    leaves: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            leaves |= _flatten(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for item in obj:
            leaves |= _flatten(item, prefix)
    else:
        leaves.add(f"{prefix}={obj}")
    return leaves


def body_similarity(a: Any, b: Any) -> float:
    """Jaccard similarity of two JSON bodies over their flattened leaves.
    1.0 means identical content; 0.0 means no shared leaves."""
    if a is None or b is None:
        return 0.0
    sa, sb = _flatten(a), _flatten(b)
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / union if union else 0.0


def contains_markers(body_text: str, markers: list[str]) -> list[str]:
    """Return the private markers that appear verbatim in a response body."""
    return [m for m in markers if m and m in body_text]
