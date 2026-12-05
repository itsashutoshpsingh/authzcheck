#!/usr/bin/env python3
"""Arrange a known crAPI state for the authzcheck benchmark: two users, each with
one onboarded vehicle. crAPI emails the vehicle VIN + pincode to MailHog, so this
reads MailHog to complete onboarding. Idempotent. Writes lab/crapi/state.json with
the known A-owned object and the private marker (A's email).

Run against a locally deployed crAPI only. Usage:
  python lab/crapi/prepare.py --base https://127.0.0.1:8443 --mailhog http://127.0.0.1:8025
"""
from __future__ import annotations

import argparse
import json
import quopri
import re
import sys
import time
from pathlib import Path

import httpx

USERS = {
    "A": {"name": "Alice", "email": "alice-ac@example.com", "number": "9811111111", "password": "Passw0rd!A"},
    "B": {"name": "Bob", "email": "bob-ac@example.com", "number": "9822222222", "password": "Passw0rd!B"},
}


def login(c, base, email, password):
    r = c.post(f"{base}/identity/api/auth/login", json={"email": email, "password": password})
    return r.json().get("token")


def vehicle_from_mailhog(mailhog, email):
    msgs = httpx.get(f"{mailhog}/api/v2/messages", timeout=20).json()
    for m in msgs["items"]:
        to = m["To"][0]["Mailbox"] + "@" + m["To"][0]["Domain"]
        if to != email:
            continue
        dec = quopri.decodestring(m["Raw"]["Data"].encode()).decode("utf-8", "replace")
        plain = re.sub(r"<[^>]+>", "", dec).replace("\r", "").replace("\n", "")
        vin = re.search(r"VIN:\s*([A-Z0-9]{11,17})", plain)
        pin = re.search(r"Pincode:\s*(\d{4,8})", plain)
        if vin and pin:
            return vin.group(1), pin.group(1)
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://127.0.0.1:8443")
    ap.add_argument("--mailhog", default="http://127.0.0.1:8025")
    args = ap.parse_args()
    c = httpx.Client(verify=False, timeout=30)
    for u in USERS.values():
        c.post(f"{args.base}/identity/api/auth/signup", json=u)  # ignore "already registered"
    tokens = {k: login(c, args.base, u["email"], u["password"]) for k, u in USERS.items()}
    if not all(tokens.values()):
        print("login failed", tokens, file=sys.stderr)
        return 1
    for k, u in USERS.items():
        t = tokens[k]
        veh = c.get(f"{args.base}/identity/api/v2/vehicle/vehicles",
                    headers={"Authorization": f"Bearer {t}"}).json()
        if veh:
            continue
        c.post(f"{args.base}/identity/api/v2/vehicle/resend_email",
               headers={"Authorization": f"Bearer {t}"})
        time.sleep(3)
        vp = vehicle_from_mailhog(args.mailhog, u["email"])
        if not vp:
            print(f"no vehicle email for {u['email']}", file=sys.stderr)
            return 1
        c.post(f"{args.base}/identity/api/v2/vehicle/add_vehicle",
               headers={"Authorization": f"Bearer {t}"},
               json={"vin": vp[0], "pincode": vp[1]})
    veh_a = c.get(f"{args.base}/identity/api/v2/vehicle/vehicles",
                  headers={"Authorization": f"Bearer {tokens['A']}"}).json()
    # seed one order for A (shop products ids are 1..n in the seeded catalogue)
    ha = {"Authorization": f"Bearer {tokens['A']}"}
    order = c.post(f"{args.base}/workshop/api/shop/orders", headers=ha,
                   json={"product_id": 1, "quantity": 1}).json()
    a_order = order.get("id") or (order.get("order") or {}).get("id")
    state = {"a_vehicle_uuid": veh_a[0]["uuid"], "a_order_id": a_order,
             "a_email": USERS["A"]["email"], "a_name": USERS["A"]["name"]}
    Path(__file__).with_name("state.json").write_text(json.dumps(state, indent=2))
    print(json.dumps(state, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
