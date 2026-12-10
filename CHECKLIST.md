# BugHunter methodology (baked into the tool)

Distilled from real hunts (Nextcloud, Discourse 5/5 dead, Automattic/WP-Job-Manager clean,
PortSwigger IDOR solved, Juice Shop 5 bugs). The scanner automates the top half; the
manual packet (emitted by `scan.py`) is this list for the half a tool cannot do.

## Rule 0 — Authorization (hard gate, non-negotiable)
Only ever test a target that invited it: bug-bounty / VDP / `security.txt` / your own asset.
`scan.py` refuses active work without `--authorized`. No "just to confirm" on others' sites.
Non-destructive PoC only; only your own test accounts; no DoS.

## Rule 1 — Honesty
Prove-it-or-drop-it. A "smell" is not a bug until you've shown an attacker can reach it.
Report CONFIRMED vs NEEDS-MANUAL vs NOTHING. Absence of findings is never "it's secure".
We cannot catch zero-days — aim: no **one-day** (known) class ships.

## Automated (scanner covers)
- Exposed files/secrets: `.git/`, `.env`, backups, `.DS_Store`, server-status, phpinfo.
- Misconfig & known CVEs & default logins (nuclei tags), subdomain takeover (dangling CNAME).
- Missing security headers (CSP/HSTS/X-Frame/X-Content-Type) — low, but real.
- Insecure cookie flags (missing Secure/HttpOnly); CORS reflecting an arbitrary Origin with credentials.
- `--dast` active fuzzing: reflected XSS (`dalfox`) + SQLi (`sqlmap`) on crawled params.
- Proof it works: `python scan.py --live-test` spins up the bundled vuln app and asserts XSS+SQLi are caught.

## Manual / Claude reasoning (the packet)
- **Access control / IDOR:** every id-addressable resource — read/edit another user's object by
  changing an id? Confirm per-object authz. (Often *ineligible* on mature programs — check policy.)
- **Auth / session:** password-reset & email-change takeover, token reuse, JWT alg/claims, OAuth.
- **Business logic:** price/coupon/quantity abuse, negatives, race conditions, workflow skips.
- **Injection reachability:** reflected params → XSS/SQLi/SSRF with a *reachable* attacker sink.
- **Outside the box** (beginners win here): forgotten/dev/staging hosts, old/ex-employee or test
  accounts still usable, secrets in JS bundles or the org's public GitHub, dangling assets.
- **Regression / sibling (white-box):** mine fresh security fixes → hunt the sibling code path
  the patch missed (A→B). Pipeline Stage 1/2 automates the lead-finding.

## Read the program policy FIRST
Severity tiers and, crucially, which classes are *eligible* (e.g. Automattic pays unauth
XSS/SQLi/RCE but rejects plain IDOR). Hunt what pays.

## Difficulty-ladder test targets (validate the tool, authorized only)
- Easy: OWASP Juice Shop (local), DVWA (local), Acunetix `*.vulnweb.com` (public, intentional).
- Medium: PortSwigger Academy labs, `ginandjuice.shop` (public, intentional).
- Hard (expect ~0 auto; manual frontier): hardened real programs (Discourse, Automattic).
