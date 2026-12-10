# Juice Shop — hands-on hunt (legal lab, localhost:3000)

_Target: OWASP Juice Shop, running on my own machine. Purpose: prove end-to-end exploitation with the full toolchain. Date: 2026-12-04._

Every finding below was **actually executed and confirmed**, not theorized.

| # | Bug | Class | Severity | Proof |
|---|-----|-------|----------|-------|
| 1 | Login as `admin` with no password | SQLi auth bypass | **Critical** | `email = ' OR 1=1--` → valid admin JWT returned |
| 2 | Dump all 24 users + bcrypt hashes | Broken access control / data exposure | **High** | `GET /api/Users` with the admin token (401 anonymous → 200) |
| 3 | Read other users' baskets | IDOR | **High** | `GET /rest/basket/1..4` — each returns a different owner's cart |
| 4 | Product search is SQL-injectable | SQLi (error-based) | **High** | `q='` and `UNION SELECT` leak verbose `SQLITE_ERROR` from the DB |
| 5 | Confidential files downloadable | Sensitive file exposure + filter bypass | **Medium** | `/ftp/acquisitions.md` ("confidential, do not distribute"); `.md`-only gate bypassed with poison null byte `package.json.bak%2500.md` → 200, 4263 B |

Automated baseline: **nuclei (medium+) = 0 findings.** The scanner caught nothing. All 5 bugs
came from manual reasoning about the app's logic — the exact gap a real hunter fills.

## How each was done

**1. SQLi auth bypass (Critical).**
`POST /rest/user/login` with body `{"email":"' OR 1=1--","password":"x"}`. The email is
concatenated straight into the SQL `WHERE`, so `' OR 1=1--` matches the first row (admin)
and comments out the password check. Response contained a real JWT for `admin@juice-sh.op`
— full account takeover without any credential.

**2. Broken access control (High).**
`GET /api/Users` returns 401 anonymously. With the admin JWT from #1 it returns **24 user
records** including emails and bcrypt password hashes — a protected admin resource reachable
by escalating through #1.

**3. IDOR on baskets (High).**
`GET /rest/basket/{id}` serves a basket by sequential id with no owner check against the
caller. Ids 1–4 returned four different owners' carts. Note: basket 4 → `UserId 11` (ids are
not 1:1), i.e. the mapping is guessable but not linear — enumeration still trivial.

**4. SQLi in product search (High).**
`GET /rest/products/search?q=` concatenates `q` into the query. `q='` and a `UNION SELECT`
both return a verbose `SQLITE_ERROR` page leaking the DB engine and query structure —
injection confirmed. (Full UNION exfil needs the exact column count; not nailed in the time
box, but the same user table was already dumped via #1→#2, so the data impact is proven.)

**5. Sensitive file exposure + filter bypass (Medium).**
`/ftp` exposes a directory listing. `acquisitions.md` is literally marked
*"This document is confidential! Do not distribute!"* and downloads freely. The server tries
to restrict `/ftp` downloads to `.md`, but a **poison null byte** —
`/ftp/package.json.bak%2500.md` — satisfies the `.md` suffix check while the OS truncates at
the null, serving `package.json.bak` (200, 4263 bytes).

## What this proves for the pipeline / methodology

- **Scanners miss app-logic bugs** (nuclei 0/5). Stages 3–4 of the pipeline — reachability +
  manual validation — are exactly where the value is. This run is a live example.
- The five bug classes here (auth bypass, broken access control, IDOR, SQLi, sensitive-file
  exposure) are the same ones to hunt on any **authorized** target.
- Full tool use works end-to-end on this machine: httpx, nuclei, curl-driven exploitation,
  Python for payload encoding + JWT/JSON parsing.

## Authorization note

Done only because Juice Shop is a lab built to be hacked, on my own machine. The identical
techniques go to **authorized** targets only (bug-bounty / VDP / security.txt / own assets).
