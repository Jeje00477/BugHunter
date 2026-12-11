# Architecture

A one-page tour of how BugHunter works and why it's built this way. For usage see the [README](README.md).

## Mental model

> Given a URL, run a set of **authorized, non-destructive** checks for **known** vulnerability
> classes, then emit an **honest** report that separates what a tool *confirmed* from what a
> human still has to judge — and make that output drop into a team's CI / GitHub Security.

Two independent tracks share the repo:

- **Black-box** (`scan.py`) — you only have the URL.
- **White-box** (`regression_leads.py` + `sibling_analysis.py`) — you have the source and hunt
  the sibling bug an incomplete security fix left behind.

## Black-box data flow (`scan.py`)

```
URL ─▶ authorization gate (--authorized) ─▶ fingerprint (httpx)
     ─▶ known-class checks                 ─▶ findings[]  ─▶ report (md / html / json / sarif)
          exposed files (curl + markers)                    + per-finding Fix
          security headers / cookies / CORS                 + validation gate (manual classes)
          JS-bundle secrets (regex)                          + CI gate (--fail-on)
          nuclei templates                                   + diff vs prior JSON (--diff)
     ─▶ [--dast] crawl params (katana) ─▶ dalfox (XSS) + sqlmap (SQLi) + open-redirect (canary)
```

Every stage returns the **same finding shape**, which is the whole data model:

```python
{"severity": "high", "name": "SQL injection (sqlmap)", "detail": "...", "confirmed": True}
```

`scan()` concatenates the stage outputs into one `findings` list. Each **serializer**
(`build_report`, `build_html_report`, `build_json_report`, `build_sarif_report`) is a pure
function of that list, so adding an output format never touches detection logic, and adding a
detection class never touches output. The CLI picks the serializer from the `--out` extension.

## Design decisions (the interesting part)

- **Honesty is the product.** Findings are `CONFIRMED` (tool-verified) vs the manual
  **validation gate** (6 yes/no questions for IDOR/logic/auth, which a scanner can't prove). The
  report states plainly that *no findings ≠ secure*. Over-claiming is the failure mode we design
  against.
- **Authorization gate.** No active scan without `--authorized`. A target's `security.txt` is a
  *hint* it invites testing, never treated as consent.
- **Low false positives, deliberately.** Exposed-file checks compare against a *bogus-path
  baseline* so a catch-all "200 for everything" site can't trigger them; `.env` needs a real
  `KEY=VALUE` line; secret regexes are high-confidence only (AKIA…, `AIza…`, private-key headers);
  open-redirect is confirmed only when the `Location` header's **host** is our canary.
- **Safe on production.** `--rate` caps req/s across every tool *and* our own probes; crawled
  URLs are **scope-filtered** (`_in_scope`) so the active fuzzers never hit a third-party host.
- **Secret hygiene.** `--cookie`/`--header` credentials are never logged or written to a report —
  only a 12-char session hash surfaces, and the subprocess wrapper is scrubbed so a tool error
  can't echo a command carrying the token. A self-test asserts this.
- **Integrates with real workflows.** SARIF 2.1.0 → GitHub code scanning; `--fail-on` → CI exit
  code; `--diff` → re-scan and surface only what changed; JSON → dashboards.
- **No heavy dependencies.** `scan.py` is pure Python stdlib and *orchestrates* best-in-class
  tools (httpx, nuclei, katana, dalfox, sqlmap) rather than reimplementing them. A missing tool
  degrades to `__ERR__ tool not found` for that stage; the scan continues.

## White-box track

A project's freshest security fix marks code nobody has re-reviewed, and an incomplete fix often
leaves a sibling bug in a path the patch missed (A→B). **Stage 1** (`regression_leads.py`) ranks a
repo's recent security commits by sibling-hunt expected value via `gh`. **Stage 2**
(`sibling_analysis.py`) pulls a fix's diff, extracts the symbols it touched, and greps the clone
for untouched call-sites — pointing a human/LLM at the best lead first. The ranking orders
attention; it is not a verdict.

## Testing

- `python scan.py --self-test` — fast, offline. Every parser, serializer, the severity sort,
  HTML-escaping, exposed-file logic, scope guard, the CI gate, the diff, and the secret-leak
  property are asserted here.
- `python scan.py --live-test` — spins up the bundled `vuln_testapp.py`, runs a real `--dast`
  scan, and asserts XSS + SQLi are both caught end to end.

## Extending it

Add a detection class = write one `scan_x(url) -> [finding dict]`, add it to the `scan()` chain,
add a `FIXES` entry, and add a self-test. Nothing else changes — the serializers, CI gate, and
diff all work on the shared finding shape automatically.
