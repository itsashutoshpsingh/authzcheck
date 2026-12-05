#!/usr/bin/env python3
"""Arrange a known OWASP Juice Shop state: two users, A's basket holds one product.
Writes lab/juiceshop/state.json with A's basket id and user id (the private marker).
Run against a local Juice Shop only. Idempotent-ish (re-registration returns an error
that is ignored)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import httpx

A = {"email": "ac-a@juice.test", "password": "Passw0rd!A"}
B = {"email": "ac-b@juice.test", "password": "Passw0rd!B"}


def register(c, base, u):
    c.post(f"{base}/api/Users/", json={**u, "passwordRepeat": u["password"],
           "securityQuestion": {"id": 1}, "securityAnswer": "x"})


def login(c, base, u):
    r = c.post(f"{base}/rest/user/login", json=u).json()
    return r["authentication"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:3000")
    args = ap.parse_args()
    c = httpx.Client(timeout=30)
    register(c, args.base, A)
    register(c, args.base, B)
    a = login(c, args.base, A)
    ha = {"Authorization": f"Bearer {a['token']}"}
    bid = a["bid"]
    # add a product to A's basket so the object has distinctive content
    existing = c.get(f"{args.base}/rest/basket/{bid}", headers=ha).json()
    if not (existing.get("data") or {}).get("Products"):
        c.post(f"{args.base}/api/BasketItems/", headers=ha,
               json={"BasketId": bid, "ProductId": 1, "quantity": 3})
    state = {"a_basket": bid, "a_userid": a["umail"] if "umail" in a else str(a.get("bid"))}
    # user id is embedded in the basket's UserId field
    basket = c.get(f"{args.base}/rest/basket/{bid}", headers=ha).json()
    state["a_userid"] = str(basket["data"]["UserId"])
    Path(__file__).with_name("state.json").write_text(json.dumps(state, indent=2))
    print(json.dumps(state, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
