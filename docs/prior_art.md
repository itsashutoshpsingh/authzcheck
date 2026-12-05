# Prior art

Broken object-level authorization (BOLA/IDOR) is #1 in the OWASP API Security Top 10,
and it is the class automated scanners miss most, because deciding it needs two
identities and a notion of who owns what.

- **OWASP ZAP** and similar DAST scanners actively fuzz a single session for
  injection, misconfiguration and disclosure. ZAP's automated api-scan has no
  cross-user model, so it does not test object ownership (measured here: 0 of 5).
  ZAP's Access Control add-on can compare two configured contexts, but it is a manual,
  GUI-driven setup and is not part of the automated scan.
- **Burp Suite** offers this through the **Authorize** and **AutoRepeater** community
  extensions and, in Burp Pro, manual request comparison — all driven by the tester.
  authzcheck ships a Burp extension in the same spirit (replay the captured request
  as a second session / anonymous and compare), plus a headless CLI that runs from an
  OpenAPI spec in CI.
- **Akto, APIsec, and other API security platforms** detect BOLA, but are hosted or
  commercial. authzcheck is a small open tool with a reproducible benchmark.

What this project adds is not a new attack — it is a **measured, reproducible
comparison on targets with known answers**: each flaw is verified by hand first, the
same OpenAPI-driven tool is run against three live deliberately-vulnerable APIs, and
the result is scored against that ground truth alongside the standard free scanner.
Every number comes from a file in `results/`.
