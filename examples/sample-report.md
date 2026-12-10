# Vulnerability scan: http://127.0.0.1:8899
_2026-12-10 - BugHunter scan (black-box, known-class MVP)_

> **Honest scope:** this checks KNOWN high-signal classes (exposed files, misconfig, missing controls, known CVEs, takeover). It does NOT find zero-days or most logic/IDOR bugs -- those need the manual packet below. **No findings is NOT proof the site is secure.**

## Fingerprint
```
http://127.0.0.1:8899 [200] [Python:3.13.0]
```

## Confirmed findings (6)
- **[HIGH] Reflected XSS (dalfox)** - [POC][V][GET][inHTML-URL] http://127.0.0.1:8899/search?q=hi%3E%3Clink+rel%3Dpreload+href%3D%2F%2Fevil.com+onload%3Dalert%281%29+class%3Ddalfox%3E
  - _Fix:_ Context-encode all user input on output and add a strict Content-Security-Policy.
- **[HIGH] Reflected XSS (dalfox)** - [POC][V][GET][headless] http://127.0.0.1:8899/search?q=javascript%3Aalert%281%29
  - _Fix:_ Context-encode all user input on output and add a strict Content-Security-Policy.
- **[HIGH] Reflected XSS (dalfox)** - [POC][V][GET][headless] http://127.0.0.1:8899/search?q=%3Cimg%2Fsrc%2Fonerror%3D.1%7Calert%601%60%3E
  - _Fix:_ Context-encode all user input on output and add a strict Content-Security-Policy.
- **[HIGH] Reflected XSS (dalfox)** - [POC][V][GET][headless] http://127.0.0.1:8899/search?q=%3Balert%281%29%3B
  - _Fix:_ Context-encode all user input on output and add a strict Content-Security-Policy.
- **[HIGH] SQL injection (sqlmap)** - Parameter: id (GET)
  - _Fix:_ Use parameterized queries / prepared statements; never concatenate input into SQL.
- **[LOW] Missing security headers** - CSP (reduces XSS impact); HSTS (forces HTTPS); clickjacking protection; MIME-sniff protection
  - _Fix:_ Set the missing headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) at the server/app.

_DAST fuzzing: fuzzed 2 parameterized URL(s) (dalfox XSS + sqlmap SQLi)._

## Manual review + validation gate for http://127.0.0.1:8899
_The scanner auto-covers known high-signal classes. The classes below need human judgement. Before calling ANY candidate a bug, pass this gate -- one NO = drop it:_

Recon:
```
http://127.0.0.1:8899 [200] [Python:3.13.0]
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
