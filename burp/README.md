# authzcheck for Burp Suite

A Burp Suite extension (Montoya API, Java 17) that tests one captured request for
broken object-level authorization, using the same oracle as the authzcheck CLI.

## Build

```bash
gradle --no-daemon build     # -> build/libs/authzcheck-burp-0.1.0.jar
```

The Montoya API is a compile-only dependency; Burp provides it at runtime.

## Use

1. In Burp, go to **Extensions → Add**, pick the jar, extension type **Java**.
2. Browse the target API **as user A** so the requests pass through Burp.
3. Open the **authzcheck** tab. Paste **user B's** session header, for example
   `Authorization: Bearer <B's token>`. Optionally paste a **private marker** — a
   value only user A should see (an email, a secret).
4. Right-click any request captured as A and choose
   **"authzcheck: test cross-user access"**.

The extension replays that exact request with B's session and with no session,
compares each response with A's (2xx + ≥60% body similarity, or the marker leaking),
and lists any finding in the authzcheck tab and the extension output.

**Only test systems you own or are authorised to test.**
