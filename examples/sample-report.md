# Vulnerability scan: https://shop.example.com
_2026-12-12 - BugHunter scan (black-box, known-class MVP)_

> **Honest scope:** this checks KNOWN high-signal classes (exposed files, misconfig, missing controls, known CVEs, takeover). It does NOT find zero-days or most logic/IDOR bugs -- those need the manual packet below. **No findings is NOT proof the site is secure.**

## Fingerprint
```
https://shop.example.com [200] [nginx, React, Express] [Acme Shop]
```

## Confirmed findings (13)
- **[HIGH] SSRF (blind, OOB callback)** - param 'url' made the server call our canary c0a1...e9.oast.fun: https://shop.example.com/api/fetch?url=...
  - _Fix:_ Allowlist outbound hosts/schemes; block link-local & private ranges (169.254.0.0/16, 127.0.0.0/8, 10/8, 192.168/16) and the cloud-metadata IP; do not follow user-controlled redirects server-side.
- **[HIGH] SSRF (cloud metadata reflected)** - param 'image' fetched http://169.254.169.254/latest/meta-data/ and reflected it: https://shop.example.com/thumbnail?image=...
  - _Fix:_ Allowlist outbound hosts/schemes; block link-local & private ranges (169.254.0.0/16, 127.0.0.0/8, 10/8, 192.168/16) and the cloud-metadata IP; do not follow user-controlled redirects server-side.
- **[HIGH] Reflected XSS (dalfox)** - [POC][V][GET] https://shop.example.com/search?q=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E
  - _Fix:_ Context-encode all user input on output and add a strict Content-Security-Policy.
- **[HIGH] SQL injection (sqlmap)** - Parameter: id (GET)
  - _Fix:_ Use parameterized queries / prepared statements; never concatenate input into SQL.
- **[HIGH] Secret in JS bundle (AWS access key id)** - https://shop.example.com/static/app.min.js
  - _Fix:_ Remove the secret from client-side code and rotate it immediately; keep secrets server-side.
- **[HIGH] Spring actuator /env exposed (leaks config/secrets)** - HTTP 200 at /actuator/env (matched '"propertySources"')
  - _Fix:_ Disable or auth-gate Spring Boot actuator in production (management.endpoints.web.exposure); /env, /heapdump, /env leak config and secrets.
- **[HIGH] IDOR / broken object-level authorization** - a second user reads another user's object at https://shop.example.com/account?id=1001
  - _Fix:_ Enforce per-object authorization on every request (verify the object belongs to the session user); never rely on IDs being unguessable.
- **[HIGH] XML external entity (XXE) -- file read** - endpoint parses XML and resolved an external entity: https://shop.example.com/xmlrpc.php
  - _Fix:_ Disable DTD processing and external-entity resolution in the XML parser (disallow-doctype-decl / FEATURE_SECURE_PROCESSING, or a hardened parser like defusedxml).
- **[MEDIUM] Open redirect** - param 'next' redirects off-site: https://shop.example.com/login?next=https://evil.example/bh
  - _Fix:_ Validate redirect targets against an allowlist; never redirect to a user-supplied absolute URL/host.
- **[MEDIUM] GraphQL introspection enabled** - https://shop.example.com/api/graphql
  - _Fix:_ Disable introspection in production (or require auth for it); it hands an attacker your full API schema.
- **[MEDIUM] Host header injection (reflected in absolute URL)** - the X-Forwarded-Host header is reflected into a URL in the response -- a password-reset-poisoning / cache-poisoning primitive
  - _Fix:_ Build absolute URLs (reset links, redirects, canonical tags) from a server-side allowlist of known hosts; never trust the Host / X-Forwarded-Host request header.
- **[LOW] Cookie missing Secure+HttpOnly** - cookie 'session'
  - _Fix:_ Add the Secure and HttpOnly flags (and SameSite) to session cookies.
- **[LOW] Missing security headers** - CSP (reduces XSS impact); HSTS (forces HTTPS)
  - _Fix:_ Set the missing headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) at the server/app.

_DAST fuzzing: fuzzed 8 parameterized URL(s) (dalfox XSS + sqlmap SQLi + open-redirect + SSRF + path-traversal + SSTI + XXE + blind cmdi/OOB)._

## Manual review + validation gate for https://shop.example.com
_The scanner auto-covers known high-signal classes. The classes below need human judgement. Before calling ANY candidate a bug, pass this gate -- one NO = drop it:_

Recon:
```
https://shop.example.com [200] [nginx, React, Express] [Acme Shop]
```

**Validation gate (all must be YES):**
1. Exploitable RIGHT NOW -- can every step be written as a real HTTP request?
2. Harms a real user who took no unusual action (not 'an admin can do X')?
3. Impact is concrete (money / PII / account takeover / RCE), not 'technically possible'?
4. Root cause is in an in-scope, production asset?
5. Checked it is not a known/accepted duplicate (disclosed reports, changelog, docs)?
6. NOT on the never-submit list (missing headers alone, SPF/DMARC, self-XSS, open-redirect alone, SSRF DNS-only, CORS wildcard with no credentialed secret)?

**Manual classes to work:**
- **Access control / IDOR:** every ID-addressable resource -- can you read/edit another user's object by changing an id? (confirm per-object authz)
- **Auth / session:** password reset & email-change takeover, token reuse, JWT alg/claims, OAuth redirect/linking.
- **Business logic:** price/coupon/quantity abuse, negative values, race conditions, workflow skips.
- **Injection reachability:** reflected params -> XSS/SQLi/SSRF where a real attacker-controlled sink is reachable (not just a smell).
- **Outside the box:** forgotten/dev/staging hosts, old employee or test accounts still active, secrets in JS bundles or the org's public repos.


## Tier-2 business-logic test plan
_Deterministically mined from the app's links and forms. These are LEADS to EXECUTE and judge against the validation gate above -- **not** confirmed findings. The tool cannot prove a business-logic bug; it points you at the highest-signal places to test._

**horizontal access (action-level IDOR)**
- `user_id` (URL/link parameter) -> point the action at another user's id -> act on their object (confirm per-object authz)

**coupon / discount abuse**
- `coupon` (URL/link parameter) -> reuse a one-time code, stack several, or apply to ineligible items (often a race too)

**workflow bypass**
- `step` (URL/link parameter) -> skip to a later step, replay an earlier one, or jump state -> bypass payment/verification

**parameter tampering (numeric)**
- `amount` (POST form field (action /checkout)) -> set it negative / zero / huge / a decimal -> underpayment, free items, or integer overflow
- `qty` (POST form field (action /checkout)) -> set it negative / zero / huge / a decimal -> underpayment, free items, or integer overflow

**privilege via parameter**
- `role` (POST form field (action /checkout)) -> raise the value to a higher role/plan -> privilege escalation if the server trusts the input
