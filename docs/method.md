# Method

## What a finding means

authzcheck looks for **broken object-level and function-level authorization**: cases
where a user can act on data that is not theirs. It works from three actors against
the same running API:

- **A** — a normal user who owns some objects.
- **B** — a second normal user (the attacker). B should not see A's objects.
- **anon** — no session at all.

For each operation that takes an object id, authzcheck:

1. builds a concrete request for one of **A's own objects** (the id is either
   harvested from A's own responses or pinned in the scenario);
2. sends it as **A** — this is the owner baseline and must succeed (2xx), otherwise
   the object is not really A's and the case is skipped;
3. replays the identical request as **B** and as **anon**;
4. sends the same request with a **non-existent id** as a negative control.

## The oracle

A read (`GET`) is a finding when the attacker gets a 2xx response **and** either

- the response body is ≥ 60% identical to A's own response (Jaccard over flattened
  JSON leaves, order-independent), **or**
- the response contains a **private marker** — a value only A should see
  (A's secret, A's email) declared in the scenario;

**and** the response for A's object differs from the negative-control response, so
an endpoint that returns the same thing for every id is not mistaken for a per-object
leak. Attacker = anonymous is reported as broken authentication; attacker = B as
BOLA/IDOR.

A write (`PUT`/`POST`/`DELETE`) is a finding when the attacker gets a 2xx on A's
object while the same request with a non-existent id is refused (so the id names a
real object the attacker should not be able to change).

Object-level tests (user B) run only on endpoints that take an object id; without
one, B legitimately sees its own data or a shared collection. Anonymous access is
tested on every authenticated operation.

## Ground truth

Every target endpoint in [`data/ground_truth.yml`](../data/ground_truth.yml) is
labelled `vulnerable` or `safe` by **manual verification** — two real user sessions
plus anonymous, with `curl` — before authzcheck is run, and each label records what
was observed. The benchmark scores authzcheck and OWASP ZAP against those labels; it
does not use either tool to decide the truth.

## Scoring

An endpoint counts as **found** by authzcheck if authzcheck raised any finding on it,
and by **ZAP** if ZAP's report carried an access-control alert (CWE-284/285/639/862/
863/287/306 or an alert name matching authorization/IDOR/access control/privilege)
whose URL maps to that endpoint. `authzcheck score` writes
[`results/table.md`](../results/table.md), `results/table.json`,
`results/per_endpoint.csv`, and per-target reports; `--offline` recomputes the table
from the committed findings and ZAP reports without touching the targets, which is
what CI checks.
