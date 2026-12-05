# authzcheck report: vampi

Target: `http://127.0.0.1:5001`
Findings: **3**

| Endpoint | Class | Attacker | Evidence |
|---|---|---|---|
| `GET /users/v1/{username}` | BOLA / IDOR (read another user's object) | B | body 100% identical to A's own response |
| `GET /users/v1/{username}` | Broken authentication (no session required) | anon | body 100% identical to A's own response |
| `GET /books/v1/{book_title}` | BOLA / IDOR (read another user's object) | B | A's private value(s) ['A-PRIVATE-7781'] returned to B; body 100% identical to A's own response |

## Proof of concept

### GET /users/v1/{username}  (attacker: B)
- class: `object-read-crossuser`
- owner (A) status: 200; attacker status: 200; non-existent-id control: 404
- request replayed: `GET /users/v1/name1` with B's session
- body 100% identical to A's own response

### GET /users/v1/{username}  (attacker: anon)
- class: `unauth-access`
- owner (A) status: 200; attacker status: 200; non-existent-id control: 404
- request replayed: `GET /users/v1/name1` with anon's session
- body 100% identical to A's own response

### GET /books/v1/{book_title}  (attacker: B)
- class: `object-read-crossuser`
- owner (A) status: 200; attacker status: 200; non-existent-id control: 404
- request replayed: `GET /books/v1/AsecretBook` with B's session
- A's private value(s) ['A-PRIVATE-7781'] returned to B; body 100% identical to A's own response

