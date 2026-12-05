# Limits — what is not tested, and why

- **Scope is a curated, verified endpoint set, not whole apps.** The benchmark scores
  8 endpoints (5 vulnerable, 3 safe) across three apps — only endpoints whose
  access-control status I verified by hand. It is a precision/recall measurement on
  known answers, not a claim to have audited every route. The denominator is small;
  read "5 of 5" as "every known flaw in scope", not "all flaws that exist".

- **DVWS-Node is not included.** Its Docker image builds from source and the build
  runs `apt-get` against the Debian archives, which this lab's egress policy blocks,
  so the image could not be built here. The crAPI/VAmPI/Juice Shop images are
  pre-built and pulled, so they run. DVWS has documented IDOR and horizontal
  access-control flaws and is a good future target.

- **OWASP ZAP is run in its automated api-scan mode** (spider + active scan from the
  OpenAPI spec, unauthenticated). That is how the baseline is usually run, and it has
  no notion of two users, so it cannot test object ownership — the 0/5 is expected,
  not a misconfiguration. ZAP *can* be scripted with authentication and custom
  scan rules; that is a different, hand-built setup and is out of scope for the
  baseline. ZAP still did its job on other classes (CSP, CORS, version leaks).

- **Function-level authorization (BFLA) without an object id is not detected.**
  Telling an admin-only action from a normal one needs role knowledge the tool does
  not have. authzcheck only tests B against endpoints that take an object id, plus
  anonymous access to any authenticated endpoint. Pure BFLA (e.g. a non-admin calling
  an admin endpoint that takes no id) is out of scope.

- **Query-parameter and body object ids** are not yet substituted; only path
  parameters and pinned ids are. Some real IDORs live in query strings
  (`?report_id=`) or request bodies.

- **The crAPI and Juice Shop labs need a small amount of app-specific setup**
  (onboarding a vehicle via the MailHog email, seeding an order, adding a basket
  item). That setup is in `lab/<app>/prepare.py` and only arranges known state; the
  detection itself is the generic engine.

- **Body similarity is a heuristic.** The 60% Jaccard threshold and the marker list
  are judgement calls. The negative control guards against endpoints that ignore the
  id, but a determined false positive/negative is possible; every finding ships with
  the owner/attacker/control status codes so it can be checked by hand.
