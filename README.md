# authzcheck

[![tests](https://github.com/itsashutoshpsingh/authzcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/itsashutoshpsingh/authzcheck/actions/workflows/ci.yml)
![licence](https://img.shields.io/badge/licence-MIT-00e5a0)

**Given an OpenAPI spec and two users' logins, authzcheck replays every object request as the other user and as nobody and flags where the server hands back data it shouldn't. On three live, deliberately-vulnerable APIs it found all 5 of 5 known broken object-level authorization (IDOR/BOLA) flaws with 0 false alarms on 3 safe endpoints, where OWASP ZAP's automated scan found 0 of 5.** It also ships as a Burp Suite extension.

Known access-control flaws found, per target ([`results/table.md`](results/table.md), every endpoint in [`results/per_endpoint.csv`](results/per_endpoint.csv), ground truth in [`data/ground_truth.yml`](data/ground_truth.yml)):

| Target | Vulnerable endpoints | authzcheck found | OWASP ZAP found | Safe endpoints | authzcheck false alarms | ZAP false alarms |
|---|---|---|---|---|---|---|
| VAmPI | 2 | **2** | 0 | 1 | 0 | 0 |
| OWASP Juice Shop | 1 | **1** | 0 | 0 | 0 | 0 |
| OWASP crAPI | 2 | **2** | 0 | 2 | 0 | 0 |
| **all** | **5** | **5** | **0** | **3** | **0** | **0** |

Every endpoint was labelled vulnerable or safe by hand (two real user sessions plus anonymous) **before** either tool ran; the labels and the evidence for each are in [`data/ground_truth.yml`](data/ground_truth.yml). OWASP ZAP 2.17.1 was run in its automated `api-scan` mode against the same OpenAPI specs; its full reports are in [`results/raw/*_zap.json`](results/raw). ZAP raised CSP, CORS, version-leak and error alerts, but no access-control alert on any of the five flaws, because its automated scan has no model of two users (see [`docs/limits.md`](docs/limits.md)).

![Known access-control flaws found per target](docs/img/benchmark.png)

## What it checks

authzcheck looks for **broken object-level and function-level authorization** — one user reading or changing another user's data. It drives three actors against the same running API:

- **A**, a normal user who owns some objects;
- **B**, a second normal user (the attacker);
- **anon**, no session.

For each operation that takes an object id it builds a request for one of **A's own** objects, confirms **A** can read it (the owner baseline), then replays the identical request as **B** and as **anon**, plus a negative control with a non-existent id. A read is a finding when the attacker gets a 2xx whose body is ≥60% identical to A's (order-independent Jaccard over JSON leaves) **or** carries a private marker only A should see, and the response differs from the non-existent-id control. A write is a finding when the attacker gets a 2xx on A's object while a non-existent id is refused. Full rules: [`docs/method.md`](docs/method.md).

Each finding ships with the owner / attacker / control status codes and the exact replayed request, as Markdown and SARIF 2.1.0 ([`results/crapi.md`](results/crapi.md), [`results/crapi.sarif`](results/crapi.sarif)).

## The three flaws, as authzcheck reports them

- **crAPI — vehicle location (crAPI Challenge 1, BOLA).** User B replays `GET /identity/api/v2/vehicle/{vehicleId}/location` with user A's vehicle id and gets A's GPS location and email back (A's email is the marker); anonymous is correctly refused (401).
- **crAPI — shop orders (BOLA + broken auth).** `GET /workshop/api/shop/orders/{order_id}` returns A's order, email and phone number to **B and to anonymous** by a sequential id.
- **VAmPI — book secret (BOLA).** `GET /books/v1/{book_title}` returns the book's private `secret` to user B.
- **VAmPI — user email (object exposure).** `GET /users/v1/{username}` returns any account's email to any user and to anonymous.
- **Juice Shop — basket (BOLA).** `GET /rest/basket/{id}` returns user A's basket (its `UserId`) to user B; a non-existent basket id returns `data: null`, which is how the tool tells a real leak from an endpoint that ignores the id.

The three **safe** endpoints (crAPI dashboard and community feed, VAmPI `/me`) return only the caller's own data or a shared-by-design collection, and authzcheck does not flag any of them.

## Burp Suite extension

`burp/` is a Montoya-API extension (Java 17). Browse the API as user A through Burp, paste user B's session header in the **authzcheck** tab, then right-click any request and choose **"authzcheck: test cross-user access"**. It replays that exact request as B and as anonymous, compares each response with A's using the same oracle as the CLI, and lists any BOLA/broken-auth finding. Build with `make burp` → `burp/build/libs/authzcheck-burp-0.1.0.jar`, then load it in Burp under Extensions → Add.

## Run it

```bash
make setup                 # uv sync (Python 3.11+)
make lab                   # pull and start the target apps in Docker (VAmPI, Juice Shop, crAPI)
make eval                  # prepare known state, scan all targets, write results/
make zap                   # OWASP ZAP automated baseline on the same specs (needs Docker)
make charts test           # chart + pytest
make rescore               # recompute results/table.* from committed findings only (no targets)
```

Scan one target on its own:

```bash
uv run authzcheck scan lab/vampi/scenario.yml -o results/
```

Point it at your own API with a small scenario file (base URL, two logins, optional
markers): see [`lab/vampi/scenario.yml`](lab/vampi/scenario.yml). **Only test systems
you own or are authorised to test.**

## How the benchmark stays honest

- Every figure comes from a file in `results/` produced by `make eval`; `make rescore` and CI recompute [`results/table.json`](results/table.json) from the committed findings and ZAP reports and fail if it no longer follows.
- Ground truth is set by manual verification, independent of both tools, and records the evidence for each label.
- The scope is a curated set of verified endpoints, not whole apps — read "5 of 5" as "every known flaw in scope". Limits, including why DVWS-Node and authenticated ZAP are out of scope, are in [`docs/limits.md`](docs/limits.md). Prior art: [`docs/prior_art.md`](docs/prior_art.md).

## Repository layout

```
src/authzcheck/   spec.py (OpenAPI), session.py (actors), harvest.py (ids + similarity),
                  oracle.py (finding decision), engine.py (replay), report.py (md+SARIF),
                  score.py (benchmark), charts.py, cli.py
lab/<app>/        scenario.yml, the OpenAPI spec, prepare.py (arrange known state)
data/             ground_truth.yml (verified labels + evidence)
burp/             Burp Suite Montoya extension (Java/Gradle)
results/          table.md, table.json, per_endpoint.csv, per-target md/SARIF, raw/ (findings + ZAP reports)
docs/             method, limits, prior_art, img/
tests/            pytest: oracle, harvest, spec, offline rescore
```

MIT licence. Copyright (c) 2026 Ashutosh Pal Singh.
