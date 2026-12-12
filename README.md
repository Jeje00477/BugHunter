# BugHunter

![BugHunter CLI demo](docs/demo-cli.svg)

[![CI](https://github.com/Jeje00477/BugHunter/actions/workflows/ci.yml/badge.svg)](https://github.com/Jeje00477/BugHunter/actions/workflows/ci.yml)

> How it works, end to end: **[ARCHITECTURE.md](ARCHITECTURE.md)**.

**A black-box web vulnerability scanner that turns a URL into an honest report — plus a white-box regression pipeline that mines a project's own security fixes for the bug the patch missed.**

Most scanners optimise for a long findings list. BugHunter optimises for **honesty**: it cleanly separates what it *confirmed* from what still needs a human, attaches a concrete fix to every finding, and never pretends that a clean scan means a secure site. It is built for the realistic goal a small team actually has — *"make sure no known (one-day) bug ships"* — not the impossible one of catching every zero-day.

> ⚠️ **Authorized testing only.** Active scanning runs only with an explicit `--authorized` flag. Point it at assets you own, or targets in a bug-bounty / VDP / `security.txt` scope. See [Ethics](#ethics--authorization).

---

## Why it's different: honesty as a feature

| Most scanners | BugHunter |
|---|---|
| One flat list, "issues found" | **CONFIRMED** (tool-verified) vs **NEEDS-MANUAL** (a reviewer gate) vs **NOTHING** |
| Report implies "clean = secure" | States plainly: *"No findings is NOT proof the site is secure"* |
| Findings without guidance | Every finding carries a one-line **Fix** |
| False positives on catch-all sites | Exposed-file checks are **catch-all-guarded**; `/.env` must contain a real `KEY=VALUE` line |
| Fuzzers wander off-host | Crawled URLs are **scope-filtered** to the target's domain before any payload is sent |

---

## Two tracks

### 1. `scan.py` — link → report (black-box)

Give it a URL; it runs authorized, non-destructive checks and writes a report.

- **Known-class coverage** — exposed files/secrets, misconfig, known CVEs, default logins, subdomain takeover (via `httpx` + `nuclei`), missing security headers, insecure cookie flags (`Secure`/`HttpOnly`), CORS origin-reflection, **leaked credentials in first-party JS bundles** (high-confidence patterns: AWS/Google/Slack/Stripe/GitHub keys, private keys), and **GraphQL introspection left enabled** (confirmed by an actual schema response).
- **Exposed API & management surface** — Swagger/OpenAPI specs, Spring Boot `actuator` (incl. `/env`, which leaks config and secrets), Prometheus `/metrics`, Go `pprof` — each confirmed by a distinctive marker, guarded against catch-all 200 pages.
- **Readable CLI** — a banner, per-stage progress, and a colour-coded severity summary printed to **stderr** (so `--out`/piped JSON/SARIF on stdout stays clean); honours `NO_COLOR` and plain pipes.
- **`--dast` active fuzzing** — reflected XSS (`dalfox`) + SQL injection (`sqlmap`) + **open redirect** (canary-confirmed) + **SSRF** + **path traversal / LFI** (confirmed by real system-file content) + **SSTI** + **XXE** (classic XML endpoints, confirmed by real file-read or an OOB callback) + **blind OS command injection** (OOB-confirmed, with `--oob`) on crawled, in-scope parameters.
- **CSRF hygiene** — flags POST forms that carry no anti-CSRF token (a lead, reported at low severity, since an app may validate via a custom header / SameSite cookie instead).
- **Host header injection** — poisons the `Host` / `X-Forwarded-Host` headers and reports a confirmed finding only when the app reflects the attacker host into an absolute URL in the response — the password-reset-poisoning / cache-poisoning primitive (full reset-link takeover still needs the reset flow, which stays in the manual packet).
- **Auth-flow takeover — email-change CSRF / no re-auth** — with an authenticated session it reads the email-change form on common settings pages and flags it when the form has **no anti-CSRF token and no password re-authentication** (CSRF or a hijacked session can then flip the account email = takeover). Non-destructive: it only reads the form, never submits a change.
- **Auth-flow takeover — password-reset poisoning** — POSTs a forgot-password request to common reset endpoints with a poisoned `Host` / `X-Forwarded-Host`; confirms (medium) when the reset response builds a link from the attacker host, or when the reset flow makes an OOB callback. That's the account-takeover primitive; reading the victim's emailed token stays manual. Non-destructive — the probe uses a throwaway `@example.com` address, so no real mailbox is contacted.
- **Tier-2 business-logic execution plan** — the scanner *cannot* confirm a business-logic bug (that needs reasoning, live execution and judgement), so it is honest about it. It deterministically mines the app's links and forms, classifies every state-changing parameter/field (price/qty, coupon, role/plan, workflow step, user id, email/reset), and for each emits a **ready-to-run test recipe** (exact tamper values + how to run it) plus a **priority** computed from *safe, read-only* recon — does the server actually use the value, is it reflected, is it a GET (CSRF-easy)? It ranks the leads so you test the highest-signal ones first. Crucially it **never fires the mutating request itself** (a negative amount could place an order, `role=admin` could escalate — that would be destructive); the mutating step and final judgement stay with the human/Claude. These are **leads, never findings**: kept out of the severity counts and SARIF results, rendered in the manual section of the MD/HTML report and as `business_logic_leads[]` (with `priority`, `test_values`, `recon`) in JSON.
- **Indicative CVSS v3.1** — each JSON finding carries a severity-banded CVSS base score + vector, clearly labelled *indicative* (score in context before a submission).
- **JWT weakness analysis** — when you pass a session token, it decodes the JWT and flags `alg=none`, a **weak/guessable HMAC secret** (dictionary-cracked offline → tokens are forgeable), and a missing `exp`. The token value itself never appears in the output.
- **SSRF, honestly confirmed** — in-band cloud-metadata reflection (needs no infrastructure) plus **blind SSRF** via `--oob`: a built-in [interactsh](https://github.com/projectdiscovery/interactsh) client (no VPS required) that registers a callback domain, injects a unique canary per parameter, and only reports a finding when the target *actually calls back* (RSA-OAEP + AES-256-CTR, mode verified against the live server).
- **`--diff old.json`** — re-scan a target and surface only the findings that are **new** since a prior JSON report (continuous monitoring).
- **2-account IDOR / broken access control** — give it a second user's session (`--cookie-b` / `--header-b`) and it crawls user A's object URLs, then replays each as user B *and* anonymously. It reports a **confirmed** finding only when B can read A's private object while anonymous is blocked — the exact cross-account diff a human pentester does, automated. (Business-logic abuse still needs a human; that stays in the manual packet, honestly.)
- **`--cookie` / `--header` authenticated scanning** — the session is threaded through every tool so pages behind login are tested. **The credential is never logged or written to the report** — only a 12-char session hash appears, and the subprocess layer is scrubbed so a tool error can't echo the command carrying the token.
- **Safe on production** — `--rate` caps requests/second across every tool and the scanner's own probes; the crawler's output is scope-filtered so the active fuzzers never touch a third-party host.
- **Output, 4 formats** — chosen by the `--out` extension: a self-contained styled **HTML** report (inline CSS, no external calls, findings HTML-escaped), **Markdown**, **JSON** (for dashboards), or **SARIF 2.1.0** (uploads straight into **GitHub code scanning** — findings show up in the repo's Security tab). For classes a scanner can't confirm, every format carries a **validation gate** (6 yes/no questions, one *no* = drop it) so a "smell" is never written up as a bug.
- **CI gate** — `--fail-on high` (or `critical`/`medium`/`low`) exits non-zero when a confirmed finding reaches that severity, so a pipeline can block a deploy on it.

### 2. `regression_leads.py` + `sibling_analysis.py` — regression hunting (white-box)

A project's freshest security fixes mark the surface nobody has re-reviewed — and an *incomplete* fix often leaves a sibling bug in a code path the patch didn't touch (A→B).

- **Stage 1** — fetch a repo's recent security-relevant commits via `gh`, rank them by sibling-hunt expected value.
- **Stage 2** — pull a fix's diff, extract the symbols it operated on, and `git grep` the clone for untouched call-sites of those symbols, so a human/LLM reviews the best lead first.
- **Validated** on Discourse fix [#47111](https://github.com/discourse/discourse/pull/47111) ("Reject unsafe upload file paths"): Stage 2 auto-surfaced `FileHelper.contained_path` still called at two untouched sites. See [`examples/regression-sibling-packet.md`](examples/regression-sibling-packet.md).

```
                      ┌─────────────── scan.py (black-box) ───────────────┐
   target URL ──────▶ │ fingerprint → known-class → --dast fuzz → report  │ ──▶ HTML / MD / JSON / SARIF
                      │   httpx        nuclei/curl    dalfox+sqlmap        │     + validation gate + CI gate
                      └───────────────────────────────────────────────────┘
                      ┌──────── regression pipeline (white-box) ──────────┐
   owner/repo ──────▶ │ Stage 1 rank fixes → Stage 2 sibling call-sites   │ ──▶ ranked A→B leads
                      │   gh api              gh diff + git grep           │
                      └───────────────────────────────────────────────────┘
```

---

## Installation

**Reviewers — zero setup just to verify it runs.** The self-test is pure Python; no external tools or network needed:
```bash
python scan.py --self-test        # offline suite — expect "self-test OK"
```

Install the `bughunter` command (optional — you can also just run `python scan.py`):
```bash
pip install -e .        # then: bughunter <url> --authorized ...
```

Real scans, `--dast`, and `--live-test` need the external tools below. Requires **Python 3.10+** and **Go 1.21+**.

```bash
# Python tool
pip install -r requirements.txt          # installs sqlmap

# Go-based scanners -> land in `$(go env GOPATH)/bin` (add that dir to PATH)
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/hahwul/dalfox/v2@latest
nuclei -update-templates

# Regression track only: GitHub CLI `gh`, then `gh auth login`
```

Verify the whole toolchain end to end — spins up the bundled vulnerable app, scans it, and asserts XSS + SQLi are caught:
```bash
python scan.py --live-test
```

Any tool that is missing from `PATH` is reported as `__ERR__ tool not found` for that check and the scan continues — it never crashes.

---

## Quickstart

```bash
# Black-box scan, known-class only
python scan.py https://your-site.com --authorized --out report.md

# Full scan: active XSS/SQLi fuzzing, polite rate, styled HTML
python scan.py https://your-site.com --authorized --dast --rate 20 --out report.html

# Add blind-SSRF detection via a public out-of-band collaborator (no VPS needed)
python scan.py https://your-site.com --authorized --dast --oob   # defaults to oast.fun

# Authenticated scan (credentials are never stored in the report)
python scan.py https://your-site.com --authorized --dast \
  --cookie "session=..." --header "Authorization: Bearer ..."

# 2-account IDOR test: give user A's and user B's sessions
python scan.py https://your-site.com --authorized \
  --cookie "session=USER_A" --cookie-b "session=USER_B"

# Re-scan later and show only what's NEW since a prior JSON report
python scan.py https://your-site.com --authorized --dast --out today.json
python scan.py https://your-site.com --authorized --dast --diff today.json

# Regression track (needs `gh auth login`)
python regression_leads.py discourse/discourse --limit 30 --out leads.md
python sibling_analysis.py discourse/discourse --sha <commit> --src <local-clone> --out packet.md
```

`scan.py` and the pipeline scripts are **pure Python standard library** — they shell out to the tools above; the only `pip` dependency is `sqlmap`.

---

## Example output

- [`examples/sample-report.html`](examples/sample-report.html) — a full styled report (open in a browser).
- [`examples/sample-report.md`](examples/sample-report.md) — the same scan in Markdown.
- [`examples/sample-report.json`](examples/sample-report.json) / [`examples/sample-report.sarif`](examples/sample-report.sarif) — the same scan as machine-readable JSON and as SARIF for GitHub code scanning.
- [`examples/juiceshop-findings.md`](examples/juiceshop-findings.md) — a hands-on manual hunt: 5 bugs fully exploited on OWASP Juice Shop (an intentionally vulnerable lab, run locally), including a SQLi auth bypass and a poison-null-byte filter bypass. Shows the gap automated scanning leaves and a human fills.
- [`examples/regression-sibling-packet.md`](examples/regression-sibling-packet.md) — the Stage-2 output on Discourse #47111.

### Use in CI / GitHub code scanning

Produce SARIF and upload it so findings land in the repo's **Security → Code scanning** tab:

```yaml
- run: python scan.py https://staging.your-site.com --authorized --dast --out results.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

Or gate a pipeline directly — this step fails the job on any confirmed high+ finding:

```bash
python scan.py https://staging.your-site.com --authorized --dast --fail-on high
```

---

## Testing

The project ships three levels of self-check — run them to see it work, no target required for the first:

```bash
python scan.py --self-test   # fast, offline: parsers, report rendering, severity sorting,
                             #   HTML-escaping, exposed-file logic, scope guard, secret hygiene
python scan.py --live-test   # end-to-end: spins up the bundled vuln_testapp.py, runs --dast,
                             #   and asserts it catches both XSS and SQLi, then tears down
```

`vuln_testapp.py` is a tiny deliberately-vulnerable app (stdlib `http.server` + in-memory SQLite) used as a repeatable fixture. One of the self-tests specifically proves the **secret-hygiene** property: a tool invocation carrying a fake token must never leak that token into an error message.

---

## Ethics & authorization

This is defensive, white-hat tooling.

- Active scanning refuses to run without `--authorized`, which asserts you own the target or are inside an approved scope (bug-bounty / VDP / `security.txt`). A present `security.txt` is treated as a *hint*, never as authorization.
- All checks are **non-destructive** — detection payloads only, no data dumping, no DoS. `--rate` keeps load polite.
- Scope-filtering prevents the fuzzers from ever hitting a host the target doesn't own.
- The included Juice Shop writeup was performed on a local, intentionally-vulnerable lab. The identical techniques go to authorized targets only.

---

## Honest limits

- It catches **known (one-day) classes**, not zero-days or most business-logic / IDOR bugs — those are handed to the validation gate for a human. Absence of findings is never proof of security.
- `sqlmap` runs at a shallow `--level`/`--risk` for speed; deep or WAF-bypass SQLi may need manual escalation.
- Scope uses a naive base-domain (not a full Public Suffix List) — it errs toward being *stricter*, never looser.
- The regression track is only as good as the target's commit hygiene; the ranking orders a human's attention, it is not a verdict.

---

## Roadmap

- [x] JSON / SARIF output (CI ingestion) + `--fail-on` CI gate
- [x] Secrets in first-party JS bundles · open redirect
- [x] Scan history + diffing (`--diff`)
- [x] `pip install` + `bughunter` command
- [x] SSRF — in-band (cloud-metadata) + blind via built-in OOB collaborator (`--oob`)
- [x] LFI · SSTI · XXE · blind command injection (OOB) · JWT · 2-account IDOR · Host-header injection
- [x] Tier-2 business-logic test-plan generator (deterministic lead mining, honestly not auto-confirmed)
- [ ] Form-based login automation (today: supply a cookie/bearer)
- [ ] Claude-assist loop that *executes* the Tier-2 leads (validation-gated), not just lists them

---

## Tech stack

Python 3 (stdlib only) · `httpx`, `nuclei`, `katana`, `dalfox` (Go) · `sqlmap` · `gh` · GitHub REST API

## License

MIT — see [LICENSE](LICENSE).
