"""HTTP sessions for the actors (user A, user B, anonymous)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx


def dig(obj: Any, dotted: str) -> Any:
    """Walk a dotted path through nested dicts/lists. 'a.b.0.c'."""
    cur = obj
    for part in dotted.split("."):
        if part == "":
            continue
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body_text: str
    json: Any = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


@dataclass
class Actor:
    name: str                         # "A", "B", "anon"
    base_url: str
    client: httpx.Client
    auth_header: dict[str, str] = field(default_factory=dict)
    extra_headers: dict[str, str] = field(default_factory=dict)

    def request(self, method: str, path: str, *, json_body: Any = None,
                query: dict | None = None, headers: dict | None = None) -> Response:
        url = self.base_url.rstrip("/") + "/" + path.lstrip("/")
        h = {**self.auth_header, **self.extra_headers, **(headers or {})}
        r = self.client.request(method, url, json=json_body, params=query, headers=h)
        parsed = None
        ctype = r.headers.get("content-type", "")
        if "json" in ctype:
            try:
                parsed = r.json()
            except (json.JSONDecodeError, ValueError):
                parsed = None
        return Response(status=r.status_code, headers=dict(r.headers),
                        body_text=r.text, json=parsed)


def make_client(verify: bool = False, timeout: float = 20.0) -> httpx.Client:
    return httpx.Client(verify=verify, timeout=timeout, follow_redirects=False)


def login(client: httpx.Client, base_url: str, spec: dict) -> dict[str, str]:
    """Run a login spec and return the auth header for the resulting actor.

    login spec keys:
      method, path, json (body), token_path (dotted path into the JSON response),
      header (template with {token}), or static_headers (dict used as-is).
    """
    if spec.get("static_headers"):
        return dict(spec["static_headers"])
    url = base_url.rstrip("/") + "/" + spec["path"].lstrip("/")
    r = client.request(spec.get("method", "POST"), url, json=spec.get("json"),
                       headers=spec.get("headers"))
    try:
        data = r.json()
    except (json.JSONDecodeError, ValueError):
        data = {}
    token = dig(data, spec["token_path"])
    if token is None:
        raise RuntimeError(f"login: token not found at '{spec['token_path']}' "
                           f"(status {r.status_code}, body {r.text[:200]})")
    template = spec.get("header", "Authorization: Bearer {token}")
    name, _, value = template.partition(":")
    return {name.strip(): value.strip().format(token=token)}
