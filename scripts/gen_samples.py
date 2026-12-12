"""Regenerate examples/sample-report.* (one findings set -> all 4 formats, consistent).

Demo data for a FICTIONAL target (shop.example.com); sized 8 HIGH / 5 MEDIUM / 2 LOW to match
docs/demo-cli.svg. Run after adding a finding class so the showcase stays in sync with the tool:

    python scripts/gen_samples.py
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repo root (parent of scripts/)
sys.path.insert(0, HERE)
import scan  # noqa: E402

URL = "https://shop.example.com"
FP = "https://shop.example.com [200] [nginx, React, Express] [Acme Shop]"
DAST = ("fuzzed 8 parameterized URL(s) (dalfox XSS + sqlmap SQLi + open-redirect + SSRF + "
        "path-traversal + SSTI + XXE + reset-poisoning + blind cmdi/OOB)")

F = [
    {"severity": "high", "name": "SSRF (blind, OOB callback)",
     "detail": "param 'url' made the server call our canary "
               "c0a1...e9.oast.fun: https://shop.example.com/api/fetch?url=...",
     "confirmed": True},
    {"severity": "high", "name": "SSRF (cloud metadata reflected)",
     "detail": "param 'image' fetched http://169.254.169.254/latest/meta-data/ and "
               "reflected it: https://shop.example.com/thumbnail?image=...",
     "confirmed": True},
    {"severity": "high", "name": "Reflected XSS (dalfox)",
     "detail": "[POC][V][GET] https://shop.example.com/search?q=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E",
     "confirmed": True},
    {"severity": "high", "name": "SQL injection (sqlmap)",
     "detail": "Parameter: id (GET)", "confirmed": True},
    {"severity": "high", "name": "Secret in JS bundle (AWS access key id)",
     "detail": "https://shop.example.com/static/app.min.js", "confirmed": True},
    {"severity": "high", "name": "Spring actuator /env exposed (leaks config/secrets)",
     "detail": "HTTP 200 at /actuator/env (matched '\"propertySources\"')", "confirmed": True},
    {"severity": "high", "name": "IDOR / broken object-level authorization",
     "detail": "a second user reads another user's object at https://shop.example.com/account?id=1001",
     "confirmed": True},
    {"severity": "high", "name": "XML external entity (XXE) -- file read",
     "detail": "endpoint parses XML and resolved an external entity: https://shop.example.com/xmlrpc.php",
     "confirmed": True},
    {"severity": "medium", "name": "Open redirect",
     "detail": "param 'next' redirects off-site: https://shop.example.com/login?next=https://evil.example/bh",
     "confirmed": True},
    {"severity": "medium", "name": "GraphQL introspection enabled",
     "detail": "https://shop.example.com/api/graphql", "confirmed": True},
    {"severity": "medium", "name": "Host header injection (reflected in absolute URL)",
     "detail": "the X-Forwarded-Host header is reflected into a URL in the response -- a "
               "password-reset-poisoning / cache-poisoning primitive",
     "confirmed": True},
    {"severity": "medium", "name": "Password-reset host-header poisoning (reset link from Host header)",
     "detail": "the reset response at /forgot-password built a link from the attacker-controlled "
               "host -> victim's reset link is hijackable",
     "confirmed": True},
    {"severity": "medium", "name": "Email-change form without CSRF token or password re-auth",
     "detail": "a state-changing email form at /settings has neither an anti-CSRF token nor a "
               "password field -> CSRF / hijacked session can take over the account",
     "confirmed": True},
    {"severity": "low", "name": "Cookie missing Secure+HttpOnly",
     "detail": "cookie 'session'", "confirmed": True},
    {"severity": "low", "name": "Missing security headers",
     "detail": "CSP (reduces XSS impact); HSTS (forces HTTPS)", "confirmed": True},
]

# Tier-2 business-logic leads (deterministically mined; NOT confirmed findings). Built via the
# real miner ((name, url) pairs + form HTML) so the demo stays faithful to the tool's output.
BIZ = scan._biz_candidates(
    [("user_id", "https://shop.example.com/account?user_id=1001"),
     ("coupon", "https://shop.example.com/cart?coupon=SAVE10"),
     ("step", "https://shop.example.com/checkout?step=4")],
    '<form method="post" action="/checkout"><input name="amount"><input name="qty">'
    '<input name="role"></form>')
BIZ.sort(key=lambda c: -c["priority"])  # same priority ordering scan_business_logic applies

args = (URL, FP, F, None, False, DAST, BIZ)
out = {
    "sample-report.md": scan.build_report(*args),
    "sample-report.html": scan.build_html_report(*args),
    "sample-report.json": scan.build_json_report(*args),
    "sample-report.sarif": scan.build_sarif_report(*args),
}
for name, body in out.items():
    p = os.path.join(HERE, "examples", name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(body)
    print("wrote", os.path.join("examples", name), "(%d bytes)" % len(body))
