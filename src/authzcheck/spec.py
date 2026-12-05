"""Load an OpenAPI 3 document and enumerate its operations."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

_HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options")


@dataclass
class Operation:
    method: str                      # upper-case
    path: str                        # templated path, e.g. /shop/orders/{order_id}
    operation_id: str
    path_params: list[str] = field(default_factory=list)
    query_params: list[str] = field(default_factory=list)
    security: bool = False           # operation declares a security requirement
    summary: str = ""

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"


def _load_raw(path: str | Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    if str(path).endswith((".yaml", ".yml")):
        return yaml.safe_load(text)
    return json.loads(text)


def load_spec(path: str | Path) -> tuple[dict, list[Operation]]:
    """Return (raw document, list of operations). Refs are not resolved; only the
    operation list, parameters and security flags are needed for replay."""
    doc = _load_raw(path)
    ops: list[Operation] = []
    top_security = bool(doc.get("security"))
    for raw_path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared_params = item.get("parameters", [])
        for method, op in item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            params = list(shared_params) + list(op.get("parameters", []))
            path_params = [p["name"] for p in params if isinstance(p, dict) and p.get("in") == "path"]
            # also pick up any {tokens} in the path itself
            for tok in re.findall(r"{([^}]+)}", raw_path):
                if tok not in path_params:
                    path_params.append(tok)
            query_params = [p["name"] for p in params if isinstance(p, dict) and p.get("in") == "query"]
            has_sec = "security" in op
            security = bool(op.get("security")) if has_sec else top_security
            opid = op.get("operationId") or f"{method.lower()}_{raw_path}"
            ops.append(
                Operation(
                    method=method.upper(),
                    path=raw_path,
                    operation_id=opid,
                    path_params=path_params,
                    query_params=query_params,
                    security=security,
                    summary=op.get("summary", ""),
                )
            )
    return doc, ops
