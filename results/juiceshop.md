# authzcheck report: juiceshop

Target: `http://127.0.0.1:3000`
Findings: **1**

| Endpoint | Class | Attacker | Evidence |
|---|---|---|---|
| `GET /rest/basket/{id}` | BOLA / IDOR (read another user's object) | B | A's private value(s) ['26'] returned to B; body 100% identical to A's own response |

## Proof of concept

### GET /rest/basket/{id}  (attacker: B)
- class: `object-read-crossuser`
- owner (A) status: 200; attacker status: 200; non-existent-id control: 200
- request replayed: `GET /rest/basket/6` with B's session
- A's private value(s) ['26'] returned to B; body 100% identical to A's own response

