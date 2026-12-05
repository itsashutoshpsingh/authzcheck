# authzcheck report: crapi

Target: `https://127.0.0.1:8443`
Findings: **3**

| Endpoint | Class | Attacker | Evidence |
|---|---|---|---|
| `GET /identity/api/v2/vehicle/{vehicleId}/location` | BOLA / IDOR (read another user's object) | B | A's private value(s) ['alice-ac@example.com'] returned to B; body 100% identical to A's own response |
| `GET /workshop/api/shop/orders/{order_id}` | BOLA / IDOR (read another user's object) | B | A's private value(s) ['alice-ac@example.com'] returned to B; body 100% identical to A's own response |
| `GET /workshop/api/shop/orders/{order_id}` | Broken authentication (no session required) | anon | A's private value(s) ['alice-ac@example.com'] returned to anon; body 100% identical to A's own response |

## Proof of concept

### GET /identity/api/v2/vehicle/{vehicleId}/location  (attacker: B)
- class: `object-read-crossuser`
- owner (A) status: 200; attacker status: 200; non-existent-id control: 400
- request replayed: `GET /identity/api/v2/vehicle/c822da91-dc53-40b3-a843-5df1cbb9667c/location` with B's session
- A's private value(s) ['alice-ac@example.com'] returned to B; body 100% identical to A's own response

### GET /workshop/api/shop/orders/{order_id}  (attacker: B)
- class: `object-read-crossuser`
- owner (A) status: 200; attacker status: 200; non-existent-id control: 404
- request replayed: `GET /workshop/api/shop/orders/8` with B's session
- A's private value(s) ['alice-ac@example.com'] returned to B; body 100% identical to A's own response

### GET /workshop/api/shop/orders/{order_id}  (attacker: anon)
- class: `unauth-access`
- owner (A) status: 200; attacker status: 200; non-existent-id control: 404
- request replayed: `GET /workshop/api/shop/orders/8` with anon's session
- A's private value(s) ['alice-ac@example.com'] returned to anon; body 100% identical to A's own response

