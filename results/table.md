# Benchmark: broken object-level authorization

Known access-control flaws found, per target ([`results/per_endpoint.csv`](per_endpoint.csv), ground truth in [`data/ground_truth.yml`](../data/ground_truth.yml)).

| Target | Vulnerable endpoints | authzcheck found | OWASP ZAP found | Safe endpoints | authzcheck false alarms | ZAP false alarms |
|---|---|---|---|---|---|---|
| vampi | 2 | 2 | 0 | 1 | 0 | 0 |
| juiceshop | 1 | 1 | 0 | 0 | 0 | 0 |
| crapi | 2 | 2 | 0 | 2 | 0 | 0 |
| **all** | **5** | **5** | **0** | **3** | **0** | **0** |

authzcheck: recall 100% (5/5 vulnerable endpoints), 0 false alarms on 3 safe endpoints.
OWASP ZAP automated scan: recall 0% (0/5).

