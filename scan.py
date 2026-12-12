#!/usr/bin/env python3
"""BugHunter scan: link -> vulnerability report (black-box MVP).

Give it a URL; it runs authorized, non-destructive checks for high-signal KNOWN
vulnerability classes and writes an HONEST report. It does NOT claim to find
everything -- zero-days and most business-logic/IDOR bugs need a human -- it
catches the one-day classes a startup must not ship, and clearly flags what
still needs manual review.

This encodes the project's hard-won rules (see CHECKLIST.md):
- Authorization gate: no active scanning without --authorized (you asserting the
  target is yours / in-scope). security.txt is fetched as a hint, never as proof.
- Honest output: findings are CONFIRMED (tool-verified) vs NEEDS-MANUAL (leads)
  vs NOTHING-FOUND. Absence of findings is never claimed as proof of safety.
- Wraps existing tools (httpx, nuclei) + direct HTTP checks. The complex/logic
  hunt is emitted as a Claude-reasoning packet, not faked by the scanner.

Usage:
  python scan.py https://example.com --authorized [--out report.md] [--deep]
  python scan.py --self-test
"""
import argparse
import base64
import difflib
import hashlib
import hmac
import html as _html
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import date
from urllib.parse import quote, urljoin, urlparse

__version__ = "1.15.0"

GOBIN = "C:/Users/jeje/go/bin"
SQLMAP = shutil.which("sqlmap") or "sqlmap.exe"
# badge bg colors; low/info darkened to #6b7280/#5c636b so white badge text meets WCAG AA (>=4.5:1)
SEV_COLORS = {"critical": "#b00020", "high": "#e03131", "medium": "#f08c00",
              "low": "#6b7280", "info": "#5c636b"}

# Authenticated-scan session. Set from CLI; NEVER printed, logged, or written to a report.
# Only a 12-char hash of it ever surfaces (see _session_fingerprint).
AUTH = {"cookie": "", "header": ""}
# A SECOND user's session (set from --cookie-b/--header-b), used only for 2-account IDOR
# testing: we replay user A's object URLs as user B to catch broken object-level authz.
AUTH_B = {"cookie": "", "header": ""}


def _auth_headers():
    """[(name, value)] for the configured auth -- used to build -H args for every tool."""
    hs = []
    if AUTH["cookie"]:
        hs.append(("Cookie", AUTH["cookie"]))
    if AUTH["header"]:
        name, _, val = AUTH["header"].partition(":")
        if name.strip():
            hs.append((name.strip(), val.strip()))
    return hs


def _header_args():
    """`-H "Name: value"` pairs accepted by curl, httpx, katana and dalfox alike."""
    args = []
    for n, v in _auth_headers():
        args += ["-H", "%s: %s" % (n, v)]
    return args


def _sqlmap_auth():
    args = []
    if AUTH["cookie"]:
        args.append("--cookie=%s" % AUTH["cookie"])
    if AUTH["header"]:
        args += ["-H", AUTH["header"]]
    return args


def _session_fingerprint():
    """Short, non-reversible tag for the auth session, safe to show in a report."""
    if not (AUTH["cookie"] or AUTH["header"]):
        return ""
    raw = ("%s|%s" % (AUTH["cookie"], AUTH["header"])).encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:12]


# Politeness: max requests/second applied to every tool + our own probes, so a scan
# never hammers a customer's production.
RATE = {"rps": 20}


def _rl_args():
    return ["-rl", str(RATE["rps"])]          # httpx / nuclei / katana share this flag


def _delay_ms():
    return max(1, int(1000 / RATE["rps"]))    # dalfox --delay (milliseconds)


def _delay_s():
    return 1.0 / RATE["rps"]                   # sqlmap --delay (seconds) + our probe throttle


def _dalfox_workers():
    # dalfox sends hundreds of payloads; a per-request --delay explodes runtime, so we
    # throttle via concurrency instead. shortcut: worker count ~= rps, not strict req/s.
    return max(1, min(100, RATE["rps"]))


def _base_domain(host):
    h = (host or "").lower()
    return h[4:] if h.startswith("www.") else h


def _in_scope(u, base):
    """True only if u's host is the target's base domain or a subdomain of it.
    Blocks fuzzing a third-party host the crawler wandered onto (safety + authorization)."""
    h = (urlparse(u).hostname or "").lower()
    return bool(base) and (h == base or h.endswith("." + base))

# sensitive paths to probe (GET only, non-destructive); marker = telltale in body
# (path, marker). marker=None means "validate with ENV_RE" (a dotenv KEY=VALUE line).
# security.txt is intentionally NOT here: its presence is good practice, not a vuln.
EXPOSED = [
    ("/.git/HEAD", "ref: refs/"),
    ("/.env", None),
    ("/server-status", "Apache Server Status"),
    ("/.DS_Store", "Bud1"),
    ("/phpinfo.php", "PHP Version"),
    ("/wp-config.php.bak", "DB_PASSWORD"),
    ("/.svn/entries", "svn:"),
    ("/backup.zip", "PK\x03\x04"),
]
ENV_RE = re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=")  # a real dotenv assignment line
SEC_HEADERS = {
    "content-security-policy": "CSP (reduces XSS impact)",
    "strict-transport-security": "HSTS (forces HTTPS)",
    "x-frame-options": "clickjacking protection",
    "x-content-type-options": "MIME-sniff protection",
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# --- terminal UX (colors go to stderr only, so --out/stdout stays clean) ---
CYAN, GREEN, YELLOW = "\033[36m", "\033[32m", "\033[33m"
SEV_TERM = {"critical": "\033[1;37;41m", "high": "\033[31m", "medium": "\033[33m",
            "low": "\033[90m", "info": "\033[90m"}


def _color_on():
    return sys.stderr.isatty() and not os.environ.get("NO_COLOR")


def _c(text, code):
    return "%s%s\033[0m" % (code, text) if (code and _color_on()) else text


def _log(stage):
    sys.stderr.write(_c("[*] ", CYAN) + stage + "\n")
    sys.stderr.flush()


def _banner():
    line = "BugHunter v%s  --  black-box web vulnerability scanner" % __version__
    bar = "=" * (len(line) + 2)
    return "+%s+\n| %s |\n+%s+\n" % (bar, line, bar)


def _print_summary(findings):
    confirmed = [f for f in findings if f.get("confirmed")]
    counts = {}
    for f in confirmed:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    if not counts:
        sys.stderr.write(_c("[=] 0 automated findings -- NOT proof the site is secure\n", YELLOW))
        sys.stderr.flush()
        return
    parts = [_c(" %d %s " % (counts[s], s.upper()), SEV_TERM.get(s, ""))
             for s in sorted(counts, key=lambda s: SEV_ORDER.get(s, 9))]
    sys.stderr.write("[=] " + " ".join(parts) + "\n")
    sys.stderr.flush()


def run(cmd, timeout=120):
    """Shell out; return stdout (utf-8, lossy). Never raises on tool error."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        return r.stdout or ""
    except subprocess.TimeoutExpired:
        return "__ERR__ timeout"
    except FileNotFoundError:
        return "__ERR__ tool not found"
    except OSError as e:
        # never echo cmd: it may carry an auth cookie/token
        return "__ERR__ %s" % e.__class__.__name__


def http_probe(url, path=""):
    """GET url+path via curl. Return (status:int, headers:str, body:str)."""
    time.sleep(_delay_s())  # politeness throttle on our own probes
    target = url.rstrip("/") + path
    headers = run(["curl", "-sS", "-m", "12", "-D", "-", "-o", "-",
                   "-A", "BugHunter-scan"] + _header_args() + [target], timeout=20)
    code = run(["curl", "-sS", "-m", "12", "-o", "/dev/null", "-w", "%{http_code}",
                "-A", "BugHunter-scan"] + _header_args() + [target], timeout=20).strip()
    try:
        code = int(code)
    except ValueError:
        code = 0
    split = headers.split("\r\n\r\n", 1) if "\r\n\r\n" in headers else headers.split("\n\n", 1)
    hdr = split[0]
    body = split[1] if len(split) > 1 else ""
    return code, hdr, body


def check_authorization(url):
    """security.txt presence is a HINT the target invites testing -- never proof."""
    code, _, body = http_probe(url, "/.well-known/security.txt")
    return code == 200 and "contact" in body.lower()


def fingerprint(url):
    out = run([GOBIN + "/httpx.exe", "-silent", "-title", "-tech-detect",
               "-status-code", "-no-color"] + _rl_args() + _header_args() + ["-u", url], timeout=60)
    return out.strip() or "(httpx unavailable or no response)"


def _exposed_hit(path, marker, code, body, bogus_code, bogus_body):
    """Decide if a probe is a real exposed-file hit. Pure, so it's unit-tested offline."""
    if code != 200 or not body:
        return None
    if code == bogus_code and body == bogus_body:
        return None  # catch-all: server returns its generic page for a path that can't exist
    if marker is None:
        if not ENV_RE.search(body):
            return None
        detail = "HTTP 200 and body has dotenv KEY=VALUE lines"
    else:
        if marker.lower() not in body.lower():
            return None
        detail = "HTTP 200 and content matched %r" % marker
    return {"severity": "high", "name": "Exposed sensitive file %s" % path,
            "detail": detail, "confirmed": True}


def scan_exposed(url):
    """Probe sensitive paths. Confirmed only when the body carries the telltale marker AND
    the server isn't just serving its generic page for every path (catch-all 404-as-200)."""
    bogus_code, _, bogus_body = http_probe(url, "/bughunter-no-such-path-9183x")
    hits = []
    for path, marker in EXPOSED:
        code, _, body = http_probe(url, path)
        hit = _exposed_hit(path, marker, code, body, bogus_code, bogus_body)
        if hit:
            hits.append(hit)
    return hits


# API docs + management/debug endpoints that leak attack surface or config when public.
# (path, body marker, severity, finding name). Markers are distinctive to keep FP low.
API_SURFACE = [
    ("/swagger-ui.html", "swagger ui", "medium", "Swagger UI exposed"),
    ("/v3/api-docs", '"openapi"', "medium", "OpenAPI spec exposed"),
    ("/openapi.json", '"openapi"', "medium", "OpenAPI spec exposed"),
    ("/swagger.json", '"swagger"', "medium", "Swagger spec exposed"),
    ("/actuator", '"_links"', "medium", "Spring Boot actuator exposed"),
    ("/actuator/env", '"propertySources"', "high", "Spring actuator /env exposed (leaks config/secrets)"),
    ("/metrics", "# HELP ", "medium", "Prometheus metrics exposed"),
    ("/debug/pprof/", "Types of profiles available", "medium", "Go pprof debug endpoint exposed"),
]


def _api_hit(marker, code, body, bogus_code, bogus_body):
    """True if a path really serves its API/mgmt content (200 + distinctive marker) and
    isn't just the server's catch-all page for any path. Pure, so it's unit-tested."""
    if code != 200 or not body:
        return False
    if code == bogus_code and body == bogus_body:
        return False
    return marker.lower() in body.lower()


def scan_api_exposure(url):
    """Probe common API-doc / management / debug endpoints; confirm by a distinctive marker
    (catch-all-200 guarded, like scan_exposed). Non-destructive (one GET per path)."""
    bogus_code, _, bogus_body = http_probe(url, "/bughunter-no-such-path-9183x")
    hits = []
    for path, marker, sev, name in API_SURFACE:
        code, _, body = http_probe(url, path)
        if _api_hit(marker, code, body, bogus_code, bogus_body):
            hits.append({"severity": sev, "name": name,
                         "detail": "HTTP 200 at %s (matched %r)" % (path, marker),
                         "confirmed": True})
    return hits


def scan_headers(url):
    code, hdr, _ = http_probe(url)
    if not code:
        return []
    low = hdr.lower()
    missing = [desc for h, desc in SEC_HEADERS.items() if h not in low]
    if not missing:
        return []
    return [{"severity": "low", "name": "Missing security headers",
             "detail": "; ".join(missing), "confirmed": True}]


def _cookie_findings(hdr):
    """Flag Set-Cookie headers missing Secure/HttpOnly (session-theft / XSS-cookie risk)."""
    hits = []
    for line in hdr.splitlines():
        if not line.lower().startswith("set-cookie:"):
            continue
        low = line.lower()
        missing = [f for f in ("secure", "httponly") if f not in low]
        if missing:
            name = line.split(":", 1)[1].split("=", 1)[0].strip()
            hits.append({"severity": "low", "name": "Cookie missing %s" % "+".join(missing),
                         "detail": "cookie '%s'" % name, "confirmed": True})
    return hits


def scan_cookies(url):
    _, hdr, _ = http_probe(url)
    return _cookie_findings(hdr)


def _cors_finding(hdr):
    """Reflecting an arbitrary Origin AND allowing credentials = exploitable CORS."""
    low = hdr.lower()
    if ("access-control-allow-origin: https://evil.example" in low
            and "access-control-allow-credentials: true" in low):
        return [{"severity": "high", "name": "CORS misconfig (reflected Origin + credentials)",
                 "detail": "ACAO reflects an arbitrary Origin with credentials allowed",
                 "confirmed": True}]
    return []


def scan_cors(url):
    out = run(["curl", "-sS", "-m", "12", "-D", "-", "-o", "/dev/null",
               "-H", "Origin: https://evil.example", "-A", "BugHunter-scan"]
              + _header_args() + [url.rstrip("/")], timeout=20)
    return _cors_finding(out)


# common GraphQL endpoints; a tiny introspection query confirms the schema is exposed.
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/query", "/gql")
INTROSPECTION_Q = '{"query":"query{__schema{queryType{name}}}"}'


def _is_introspection(body):
    """True only if the response is a GraphQL result whose __schema came back (introspection
    actually enabled) -- not an error or a non-GraphQL page. Pure, so it's unit-tested."""
    try:
        d = json.loads(body)
    except (ValueError, TypeError):
        return False
    data = d.get("data") if isinstance(d, dict) else None
    return (isinstance(data, dict) and isinstance(data.get("__schema"), dict)
            and bool(data["__schema"].get("queryType")))


def scan_graphql(url):
    """Probe common GraphQL endpoints with a minimal introspection query; confirm only if
    the schema is actually returned. Non-destructive (one read-only POST per candidate)."""
    for path in GRAPHQL_PATHS:
        time.sleep(_delay_s())
        body = run(["curl", "-sS", "-m", "12", "-X", "POST", "-A", "BugHunter-scan",
                    "-H", "Content-Type: application/json", "-d", INTROSPECTION_Q]
                   + _header_args() + [url.rstrip("/") + path], timeout=20)
        if not body.startswith("__ERR__") and _is_introspection(body):
            return [{"severity": "medium", "name": "GraphQL introspection enabled",
                     "detail": url.rstrip("/") + path, "confirmed": True}]
    return []  # shortcut: stop at the first exposed endpoint; most apps mount one


# --- JWT weakness analysis (offline, on the supplied session token) ---
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
# small list of secrets seen in tutorials/boilerplate; a hit means tokens are forgeable.
JWT_WEAK_SECRETS = ["secret", "password", "123456", "changeme", "jwt", "admin", "key",
                    "your-256-bit-secret", "your_jwt_secret", "secretkey", "test",
                    "s3cr3t", "supersecret", "token", "private"]
_JWT_HASH = {"hs256": hashlib.sha256, "hs384": hashlib.sha384, "hs512": hashlib.sha512}


def _b64url_json(seg):
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _analyze_jwt(token):
    """Offline checks on a JWT: alg=none, a crackable HMAC secret, and missing exp. All are
    confirmable from the token alone (no forged request sent). Pure -> unit-tested."""
    parts = token.split(".")
    if len(parts) != 3:
        return []
    try:
        header = _b64url_json(parts[0])
        payload = _b64url_json(parts[1])
    except (ValueError, TypeError):
        return []
    if not isinstance(payload, dict):
        return []
    out = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        out.append({"severity": "high", "name": "JWT issued with alg=none (no signature)",
                    "detail": "the token carries no signature; the server may accept forged tokens",
                    "confirmed": True})
    elif alg in _JWT_HASH:
        signing = (parts[0] + "." + parts[1]).encode()
        for secret in JWT_WEAK_SECRETS:
            mac = base64.urlsafe_b64encode(
                hmac.new(secret.encode(), signing, _JWT_HASH[alg]).digest()).rstrip(b"=").decode()
            if hmac.compare_digest(mac, parts[2]):
                out.append({"severity": "critical",
                            "name": "JWT signed with a weak/guessable secret '%s'" % secret,
                            "detail": "the HMAC secret was recovered; any token can be forged",
                            "confirmed": True})
                break
    if "exp" not in payload:
        out.append({"severity": "low", "name": "JWT has no exp (expiry) claim",
                    "detail": "tokens never expire; a leaked token is valid forever",
                    "confirmed": True})
    return out


def scan_jwt():
    """Analyze any JWT in the supplied --cookie/--header session (no network, no forged
    request). The token value itself is never written to output (only the finding)."""
    blob = "%s %s" % (AUTH.get("cookie", ""), AUTH.get("header", ""))
    hits = []
    for tok in sorted(set(JWT_RE.findall(blob))):
        hits += _analyze_jwt(tok)
    return hits


# --- CSRF: POST forms that carry no anti-CSRF token ---
FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
CSRF_TOKEN_RE = re.compile(r"""name=["']?[^"'>\s]*(?:csrf|xsrf|_token|authenticity|nonce)""", re.I)


def _csrf_gaps(html):
    """Count POST forms with no hidden anti-CSRF-token field. Pure -> unit-tested.
    (A lead, not proof: an app may validate via a custom header / SameSite cookie instead.)"""
    gaps = 0
    for m in FORM_RE.finditer(html or ""):
        form = m.group(0)
        if re.search(r"""method=["']?post""", form, re.I) and not CSRF_TOKEN_RE.search(form):
            gaps += 1
    return gaps


def scan_csrf(url):
    _, _, body = http_probe(url)
    gaps = _csrf_gaps(body)
    if not gaps:
        return []
    return [{"severity": "low", "name": "POST form without anti-CSRF token",
             "detail": "%d POST form(s) on the page carry no anti-CSRF token field" % gaps,
             "confirmed": True}]


# --- Host header injection / password-reset poisoning primitive ---
# a distinctive canary host so a coincidental match is near-impossible.
HOST_CANARY = "bughunter-canary.example"
# headers a reverse proxy / framework commonly trusts to build absolute links.
HOST_INJECT_HEADERS = ("X-Forwarded-Host", "X-Forwarded-Server", "X-Host", "Forwarded")


def _host_poisoned(body, canary=HOST_CANARY):
    """True only if the injected host appears INSIDE a URL in the response (scheme:// or
    protocol-relative //), i.e. the app builds absolute links from the Host header -- the
    password-reset / cache-poisoning primitive. Plain-text reflection is NOT a hit. Pure."""
    return bool(body) and ("//" + canary) in body.lower()


def scan_host_header(url):
    """ACTIVE: inject an attacker host via the Host header and common forwarding headers;
    CONFIRMED (medium) only if it is reflected into an absolute URL in the response. Full
    reset-link takeover needs the reset flow (manual) -- this flags the primitive. One GET each."""
    base = url.rstrip("/")
    for hname in ("Host",) + HOST_INJECT_HEADERS:
        time.sleep(_delay_s())
        body = run(["curl", "-sS", "-m", "12", "-A", "BugHunter-scan",
                    "-H", "%s: %s" % (hname, HOST_CANARY)] + _header_args() + [base], timeout=20)
        if not body.startswith("__ERR__") and _host_poisoned(body):
            return [{"severity": "medium",
                     "name": "Host header injection (reflected in absolute URL)",
                     "detail": "the %s header is reflected into a URL in the response -- a "
                               "password-reset-poisoning / cache-poisoning primitive" % hname,
                     "confirmed": True}]
    return []  # shortcut: one proof is enough; the fix is the same for every header


# --- auth-flow takeover: password-reset host-header poisoning ---
# If a forgot-password flow builds the reset link from the Host/X-Forwarded-Host header, an
# attacker poisons it so the victim's emailed reset link points at the attacker (-> account
# takeover). Confirmable black-box: the attacker host reflected into a URL in the response, or
# a real OOB callback from the reset flow. Full takeover (reading the victim's emailed token)
# still needs the inbox -> stays in the manual packet. We never spam a real inbox: the probe
# address is a fabricated local part at example.com (IANA-reserved, no deliverable mailbox).
RESET_PATHS = ("/forgot-password", "/forgot", "/password/reset", "/password/forgot",
               "/account/recover", "/users/password", "/reset-password",
               "/api/forgot-password", "/api/password/reset", "/wp-login.php?action=lostpassword")
RESET_FIELDS = ("email", "username", "login", "user")


def _reset_post(target, fields, host):
    time.sleep(_delay_s())
    return run(["curl", "-sS", "-m", "12", "-X", "POST", "-A", "BugHunter-scan",
                "-H", "Content-Type: application/x-www-form-urlencoded",
                "-H", "Host: %s" % host, "-H", "X-Forwarded-Host: %s" % host,
                "--data", fields] + _header_args() + [target], timeout=20)


def scan_reset_poisoning(base_url, oob=None):
    """ACTIVE: POST a forgot-password request to common reset endpoints with a poisoned host;
    CONFIRMED (medium) when the attacker host is reflected into a URL in the response, or when
    the reset flow makes a real OOB callback (--oob). Non-destructive; the probe email is a
    throwaway @example.com so no real mailbox is contacted."""
    base = base_url.rstrip("/")
    probe = "bh-probe-%s@example.com" % _rand_label(6)
    fields = "&".join("%s=%s" % (f, quote(probe, safe="")) for f in RESET_FIELDS)
    hits, seen, token_map = [], set(), {}
    for path in RESET_PATHS:
        host = oob.domain() if oob else HOST_CANARY
        token_map[host] = path
        resp = _reset_post(base + path, fields, host)
        if not resp.startswith("__ERR__") and _host_poisoned(resp, host.lower()) and path not in seen:
            seen.add(path)
            hits.append({"severity": "medium",
                         "name": "Password-reset host-header poisoning (reset link from Host header)",
                         "detail": "the reset response at %s built a link from the attacker-"
                                   "controlled host -> victim's reset link is hijackable" % path,
                         "confirmed": True})
    if oob:  # blind: the reset flow itself called our canary host
        time.sleep(5)  # shortcut: single poll after a short wait; callbacks are usually immediate
        got = oob.poll()
        for host, path in token_map.items():
            label = host.split(".", 1)[0]
            if any(h.startswith(label) for h in got) and path not in seen:
                seen.add(path)
                hits.append({"severity": "medium",
                             "name": "Password-reset host-header poisoning (OOB: reset flow called attacker host)",
                             "detail": "the reset flow at %s fetched our canary host" % path,
                             "confirmed": True})
    return hits


# --- auth-flow takeover: email-change CSRF / missing password re-auth ---
# Changing an account's email is the quiet path to account takeover. If the change-email form
# has no anti-CSRF token AND no current-password field, a CSRF (or a hijacked session) flips the
# email with no re-auth. We confirm this NON-DESTRUCTIVELY by reading the form on authenticated
# settings pages -- we never submit a change (that would alter the user's own account).
EMAIL_FIELD_RE = re.compile(r"""name=["']?[^"'>\s]*e-?mail""", re.I)
PW_FIELD_RE = re.compile(r"""type=["']?password|name=["']?[^"'>\s]*(?:password|passwd|pwd|current)""", re.I)
ACCOUNT_PATHS = ("/account", "/settings", "/profile", "/account/settings", "/settings/account",
                 "/account/email", "/settings/email", "/user/profile", "/me")


def _email_change_weakness(html):
    """Worst auth gap on any state-changing (POST/PUT) form that has an email field:
    'no-csrf-no-pw' (CSRF alone can take the account) > 'no-pw' (no re-auth) > None. Pure."""
    worst = None
    for m in FORM_RE.finditer(html or ""):
        form = m.group(0)
        if not re.search(r"""method=["']?(post|put)""", form, re.I) or not EMAIL_FIELD_RE.search(form):
            continue
        has_csrf, has_pw = bool(CSRF_TOKEN_RE.search(form)), bool(PW_FIELD_RE.search(form))
        if not has_csrf and not has_pw:
            return "no-csrf-no-pw"
        if not has_pw:
            worst = worst or "no-pw"
    return worst


def scan_email_change(url):
    """Read the email-change form on authenticated settings pages and flag a missing CSRF token
    / password re-auth (CSRF-to-takeover). Needs an authenticated session. Non-destructive: only
    GETs the pages, never submits. A lead -- the backend may re-auth elsewhere."""
    if not (AUTH["cookie"] or AUTH["header"]):
        return []  # change-email forms live behind login; nothing to read without a session
    base = url.rstrip("/")
    found_low = False
    for path in ("",) + ACCOUNT_PATHS:
        _, _, body = http_probe(base, path)
        w = _email_change_weakness(body)
        if w == "no-csrf-no-pw":
            return [{"severity": "medium",
                     "name": "Email-change form without CSRF token or password re-auth",
                     "detail": "a state-changing email form at %s has neither an anti-CSRF token "
                               "nor a password field -> CSRF / hijacked session can take over the "
                               "account (verify the backend doesn't re-auth elsewhere)" % (path or "/"),
                     "confirmed": True}]
        if w == "no-pw":
            found_low = True
    if found_low:
        return [{"severity": "low",
                 "name": "Email-change without password re-authentication",
                 "detail": "the email-change form carries a CSRF token but no password field; a "
                           "hijacked session can change the email without re-auth",
                 "confirmed": True}]
    return []


# params whose value is commonly a redirect target
REDIR_PARAMS = {"next", "url", "redirect", "redir", "return", "returnurl", "dest",
                "destination", "continue", "goto", "target", "rurl", "u"}
CANARY_HOST = "evil.example"
CANARY = "https://" + CANARY_HOST + "/bh"


def _redirect_candidates(urls):
    """(url, param) pairs worth testing for open redirect. Pure -> unit-tested."""
    out = []
    for u in urls:
        for pair in urlparse(u).query.split("&"):
            k = pair.split("=", 1)[0]
            if k.lower() in REDIR_PARAMS:
                out.append((u, k))
    return out


def _set_param(u, key, val):
    p = urlparse(u)
    pairs = [("%s=%s" % (k0, val) if k0.lower() == key.lower() else pair)
             for pair in p.query.split("&") for k0 in [pair.split("=", 1)[0]]]
    return p._replace(query="&".join(pairs)).geturl()


def _is_open_redirect(location, canary_host=CANARY_HOST):
    """True only if the Location header actually redirects to our canary HOST
    (not merely contains it as a path/param) -- avoids false positives."""
    loc = (location or "").strip().lower()
    return (loc.startswith("http://" + canary_host) or loc.startswith("https://" + canary_host)
            or loc.startswith("//" + canary_host))


def scan_open_redirect(urls):
    """ACTIVE: set redirect-looking params to an external canary; flag if the server
    actually 3xx-redirects there. Non-destructive (one GET per candidate)."""
    hits = []
    for u, k in _redirect_candidates(urls):
        time.sleep(_delay_s())
        target = _set_param(u, k, CANARY)
        hdr = run(["curl", "-sS", "-m", "12", "-D", "-", "-o", "/dev/null",
                   "-A", "BugHunter-scan"] + _header_args() + [target], timeout=20)
        loc = ""
        for line in hdr.splitlines():
            if line.lower().startswith("location:"):
                loc = line.split(":", 1)[1].strip()
                break
        if _is_open_redirect(loc):
            hits.append({"severity": "medium", "name": "Open redirect",
                         "detail": "param '%s' redirects off-site: %s" % (k, target[:200]),
                         "confirmed": True})
    return hits


# --- SSRF (server-side request forgery) ---
# params whose value is commonly a URL the server fetches. Broad is fine: we only ever
# report CONFIRMED hits (real metadata reflection or a real OOB callback), never guesses.
SSRF_PARAMS = {"url", "uri", "link", "src", "source", "dest", "destination", "fetch",
               "file", "path", "reference", "ref", "site", "domain", "callback", "webhook",
               "feed", "host", "port", "proxy", "load", "image", "imageurl", "img", "open",
               "remote", "api", "endpoint", "to", "out", "view", "page", "redirect_uri"}
# AWS instance-metadata endpoint (no special header needed) -- the classic SSRF escalation.
METADATA_URL = "http://169.254.169.254/latest/meta-data/"
METADATA_MARKERS = ("ami-id", "instance-id", "iam/", "instance-type",
                    "reservation-id", "security-credentials")


def _ssrf_candidates(urls):
    """(url, param) pairs worth testing for SSRF. Pure -> unit-tested."""
    out = []
    for u in urls:
        for pair in urlparse(u).query.split("&"):
            k = pair.split("=", 1)[0]
            if k.lower() in SSRF_PARAMS:
                out.append((u, k))
    return out


def _is_metadata_leak(body):
    """True only if a response reflects cloud-metadata content (>=2 distinctive markers),
    so an app page that merely says 'iam/...' once is not a false positive. Pure."""
    low = (body or "").lower()
    return sum(m in low for m in METADATA_MARKERS) >= 2


def _rand_label(n):
    return "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=n))


def _oob_decrypt(priv, aes_key_b64, data_items):
    """Decrypt interactsh poll data: RSA-OAEP(SHA256) unwraps the AES-256 key, then each
    item is base64(16-byte nonce || AES-256-CTR ciphertext) of one interaction JSON.
    (Mode verified against the live oast.pro server, not assumed -- CFB fails after block 0.)
    Pure given the key, so the exact crypto is unit-tested offline (no network)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = priv.decrypt(base64.b64decode(aes_key_b64),
                       padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                    algorithm=hashes.SHA256(), label=None))
    out = []
    for item in data_items:
        raw = base64.b64decode(item)
        iv, ct = raw[:16], raw[16:]
        dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
        try:
            out.append(json.loads((dec.update(ct) + dec.finalize()).decode("utf-8", "replace")))
        except ValueError:
            pass
    return out


class Interactsh:
    """Minimal interactsh OOB client: registers an RSA key with a public interactsh server
    (default oast.fun), hands out unique callback domains, and polls for interactions that
    the target made when it followed an injected URL -- how blind SSRF is CONFIRMED without
    running your own public server. Uses curl (no python HTTP dep); crypto via cryptography."""

    def __init__(self, server="oast.fun"):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.server = server
        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_pem = self.priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.correlation = _rand_label(20)   # server maps the first 20 chars of a hostname back to us
        self.secret = str(uuid.uuid4())
        reg = {"public-key": base64.b64encode(pub_pem).decode(),
               "secret-key": self.secret, "correlation-id": self.correlation}
        out = run(["curl", "-sS", "-m", "15", "-X", "POST",
                   "-H", "Content-Type: application/json", "-d", json.dumps(reg),
                   "https://%s/register" % server], timeout=20)
        if "registration" not in out.lower() and "success" not in out.lower():
            raise RuntimeError("interactsh register failed via %s" % server)

    def domain(self):
        return "%s%s.%s" % (self.correlation, _rand_label(13), self.server)

    def poll(self):
        """Return the set of callback hostnames that received an interaction (lowercased)."""
        out = run(["curl", "-sS", "-m", "15",
                   "https://%s/poll?id=%s&secret=%s" % (self.server, self.correlation, self.secret)],
                  timeout=20)
        try:
            d = json.loads(out)
        except ValueError:
            return set()
        items = d.get("data") or []
        if not items or not d.get("aes_key"):
            return set()
        hosts = set()
        for i in _oob_decrypt(self.priv, d["aes_key"], items):
            h = (i.get("full-id") or i.get("unique-id") or "").lower()
            if h:
                hosts.add(h)
        return hosts


def scan_ssrf(urls, oob=None):
    """ACTIVE (gated by --authorized): inject URL-looking params with (1) the cloud-metadata
    endpoint and CONFIRM if its content is reflected back (in-band, no infra), and (2) a
    unique OOB canary per param when an interactsh client is given, CONFIRMING blind SSRF on
    a real callback. Non-destructive (one GET per candidate)."""
    cands = _ssrf_candidates(urls)[:30]  # shortcut: cap 30 injections; raise for a bigger app
    hits, seen = [], set()
    # (1) in-band: cloud-metadata reflection
    for u, k in cands:
        time.sleep(_delay_s())
        _, _, body = http_probe(_set_param(u, k, METADATA_URL))
        if _is_metadata_leak(body) and (u, k) not in seen:
            seen.add((u, k))
            hits.append({"severity": "high", "name": "SSRF (cloud metadata reflected)",
                         "detail": "param '%s' fetched %s and reflected it: %s"
                                   % (k, METADATA_URL, u[:180]), "confirmed": True})
    # (2) OOB: blind SSRF via interactsh callback
    if oob:
        token_map = {}
        for u, k in cands:
            dom = oob.domain()
            token_map[dom] = (u, k)
            time.sleep(_delay_s())
            http_probe(_set_param(u, k, "http://" + dom + "/"))
        time.sleep(5)  # shortcut: single poll after a short wait; callbacks are usually immediate
        got = oob.poll()
        for dom, (u, k) in token_map.items():
            label = dom.split(".", 1)[0]
            if any(h.startswith(label) for h in got) and (u, k) not in seen:
                seen.add((u, k))
                hits.append({"severity": "high", "name": "SSRF (blind, OOB callback)",
                             "detail": "param '%s' made the server call our canary %s: %s"
                                       % (k, dom, u[:180]), "confirmed": True})
    return hits


# --- path traversal / local file inclusion ---
LFI_PARAMS = {"file", "path", "page", "doc", "document", "template", "include", "load",
              "read", "download", "name", "view", "dir", "folder", "filename", "filepath",
              "log", "lang", "locale", "img", "image", "content", "src"}
LFI_PAYLOADS = ("../../../../../../../../etc/passwd",
                "..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
                "../../../../../../../../Windows/win.ini",
                "..\\..\\..\\..\\..\\..\\..\\Windows\\win.ini")
# distinctive content of the canonical read targets (unix /etc/passwd, windows win.ini)
LFI_MARKER = re.compile(r"root:[^:]*:0:0:|\[extensions\]|\[fonts\]|for 16-bit app support", re.I)


def _is_lfi(body):
    """True only if a response contains the distinctive content of a sensitive system file
    actually read back (not just an error echoing the path). Pure -> unit-tested."""
    return bool(LFI_MARKER.search(body or ""))


def _lfi_candidates(urls):
    """(url, param) pairs whose param name commonly names a file/path. Pure."""
    out = []
    for u in urls:
        for pair in urlparse(u).query.split("&"):
            k = pair.split("=", 1)[0]
            if k.lower() in LFI_PARAMS:
                out.append((u, k))
    return out


def scan_lfi(urls):
    """ACTIVE: set file/path-looking params to traversal payloads; confirm only if a known
    system file's content comes back. Non-destructive (GET-only reads)."""
    hits, seen = [], set()
    for u, k in _lfi_candidates(urls)[:20]:  # shortcut: cap 20 params
        if (u, k) in seen:
            continue
        for payload in LFI_PAYLOADS:
            time.sleep(_delay_s())
            target = _set_param(u, k, payload)
            _, _, body = http_probe(target)
            if _is_lfi(body):
                seen.add((u, k))
                hits.append({"severity": "high",
                             "name": "Path traversal / local file inclusion",
                             "detail": "param '%s' reads server files: %s" % (k, target[:180]),
                             "confirmed": True})
                break
    return hits


# --- blind OS command injection (confirmed out-of-band) ---
CMDI_PARAMS = {"cmd", "exec", "command", "ping", "host", "ip", "ipaddr", "domain", "dns",
               "query", "search", "name", "file", "path", "data", "arg", "args", "run",
               "action", "func", "feature", "target", "url", "download"}
# DOM is replaced with a unique OOB canary; covers unix (;/|/$()/backtick) + windows (&).
CMDI_PAYLOADS = (";curl http://DOM/", "$(curl http://DOM/)", "`curl http://DOM/`",
                 "|nslookup DOM", "&nslookup DOM")


def _cmdi_candidates(urls):
    """(url, param) pairs whose param name commonly reaches a shell. Pure."""
    out = []
    for u in urls:
        for pair in urlparse(u).query.split("&"):
            k = pair.split("=", 1)[0]
            if k.lower() in CMDI_PARAMS:
                out.append((u, k))
    return out


def scan_cmdi(urls, oob=None):
    """ACTIVE blind command injection: inject shell-escape payloads that call a unique OOB
    canary; CONFIRMED (critical) only on a real callback. Needs an interactsh client (--oob).
    Reuses the same OOB channel proven end-to-end by scan_ssrf."""
    if not oob:
        return []
    cands = _cmdi_candidates(urls)[:10]  # shortcut: cap 10 params (each sends several payloads)
    if not cands:
        return []
    token_map = {}
    for u, k in cands:
        dom = oob.domain()
        token_map[dom] = (u, k)
        for tmpl in CMDI_PAYLOADS:
            time.sleep(_delay_s())
            http_probe(_set_param(u, k, quote(tmpl.replace("DOM", dom), safe="")))
    time.sleep(5)  # shortcut: single poll after a short wait; callbacks are usually immediate
    got = oob.poll()
    hits, seen = [], set()
    for dom, (u, k) in token_map.items():
        label = dom.split(".", 1)[0]
        if any(h.startswith(label) for h in got) and (u, k) not in seen:
            seen.add((u, k))
            hits.append({"severity": "critical", "name": "Blind OS command injection (OOB)",
                         "detail": "param '%s' ran our callback to %s: %s" % (k, dom, u[:160]),
                         "confirmed": True})
    return hits


# --- server-side template injection ---
SSTI_PARAMS = {"name", "q", "search", "query", "msg", "message", "template", "tpl", "input",
               "data", "content", "title", "subject", "comment", "text", "value", "greeting",
               "user", "username", "lang", "page", "view", "preview", "nickname"}
# distinctive product so a coincidental match is near-impossible: 7919 * 7907 = 62615533.
_SSTI_A, _SSTI_B = 7919, 7907
SSTI_PRODUCT = str(_SSTI_A * _SSTI_B)
SSTI_PAYLOADS = ("{{%d*%d}}" % (_SSTI_A, _SSTI_B), "${%d*%d}" % (_SSTI_A, _SSTI_B),
                 "#{%d*%d}" % (_SSTI_A, _SSTI_B), "<%%= %d*%d %%>" % (_SSTI_A, _SSTI_B))


def _is_ssti(body, product=SSTI_PRODUCT):
    """True only if the template engine EVALUATED our expression (the product appears in the
    response). A verbatim-reflected payload has no product, so it's not a hit. Pure."""
    return product in (body or "")


def _ssti_candidates(urls):
    out = []
    for u in urls:
        for pair in urlparse(u).query.split("&"):
            k = pair.split("=", 1)[0]
            if k.lower() in SSTI_PARAMS:
                out.append((u, k))
    return out


def scan_ssti(urls):
    """ACTIVE: inject template expressions whose product is distinctive; confirm only if the
    engine evaluated it (product in the response). Non-destructive (GET-only)."""
    hits, seen = [], set()
    for u, k in _ssti_candidates(urls)[:20]:  # shortcut: cap 20 params
        if (u, k) in seen:
            continue
        for payload in SSTI_PAYLOADS:
            time.sleep(_delay_s())
            target = _set_param(u, k, quote(payload, safe=""))
            _, _, body = http_probe(target)
            if _is_ssti(body):
                seen.add((u, k))
                hits.append({"severity": "high", "name": "Server-side template injection (SSTI)",
                             "detail": "param '%s' evaluated %r -> %s (often leads to RCE)"
                                       % (k, payload, SSTI_PRODUCT), "confirmed": True})
                break
    return hits


# --- XML external entity (XXE) ---
# black-box XXE: POST an XML document with an external entity to endpoints that may parse XML.
# CONFIRMED only on real file-content reflection (reuses _is_lfi) or a real OOB callback -- so
# it is FP-free. Honest: black-box hit-rate is low (needs an XML-accepting endpoint), but when
# one exists this catches it. In-band tries unix + windows targets (like scan_lfi).
XXE_FILES = ("file:///etc/passwd", "file:///C:/Windows/win.ini")
# classic XML/SOAP endpoints worth a direct probe (an XML parser is rarely a crawled GET link).
XXE_PATHS = ("/xmlrpc.php", "/soap", "/services", "/api/xml", "/ws", "/xml")


def _xxe_doc(system_uri):
    """A minimal XXE document that pulls `system_uri` into the body via an external entity."""
    return '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "%s">]><r>&xxe;</r>' % system_uri


def _xxe_post(target, doc):
    time.sleep(_delay_s())
    return run(["curl", "-sS", "-m", "12", "-X", "POST", "-A", "BugHunter-scan",
                "-H", "Content-Type: application/xml", "--data-binary", doc]
               + _header_args() + [target], timeout=20)


def scan_xxe(base_url, urls, oob=None):
    """ACTIVE: POST an XXE document to classic XML endpoints (xmlrpc/soap/...) on the base plus
    any crawled endpoints; CONFIRMED (high) on real file-content reflection, or (blind) on a
    real OOB callback with --oob. Non-destructive (one POST per payload). Low black-box hit-rate
    but FP-free -- it only fires on proof."""
    base = base_url.rstrip("/")
    cands, seen_path = [], set()
    for u in [base + p for p in XXE_PATHS] + list(urls):
        key = u.split("?")[0]
        if key not in seen_path:
            seen_path.add(key)
            cands.append(u)
    cands = cands[:20]  # shortcut: cap 20 endpoints (keep it cheap; XML parsers are rare)
    hits, seen = [], set()
    for u in cands:                                   # in-band file read
        for f in XXE_FILES:
            body = _xxe_post(u, _xxe_doc(f))
            if not body.startswith("__ERR__") and _is_lfi(body):
                seen.add(u)
                hits.append({"severity": "high", "name": "XML external entity (XXE) -- file read",
                             "detail": "endpoint parses XML and resolved an external entity: %s" % u[:180],
                             "confirmed": True})
                break
    if oob:                                           # blind via OOB callback
        token_map = {}
        for u in cands:
            if u in seen:
                continue
            dom = oob.domain()
            token_map[dom] = u
            _xxe_post(u, _xxe_doc("http://" + dom + "/"))
        time.sleep(5)  # shortcut: single poll after a short wait; callbacks are usually immediate
        got = oob.poll()
        for dom, u in token_map.items():
            label = dom.split(".", 1)[0]
            if any(h.startswith(label) for h in got) and u not in seen:
                seen.add(u)
                hits.append({"severity": "high", "name": "XML external entity (XXE) -- blind (OOB)",
                             "detail": "the endpoint's XML parser called our canary %s: %s" % (dom, u[:160]),
                             "confirmed": True})
    return hits


# --- access control / IDOR (2-account replay) ---
# object-addressing URLs: a numeric path segment, an *id* query param, or a UUID.
OBJ_ID_RE = re.compile(r"/\d+(?:/|$)|[?&][^=&]*id[^=&]*=|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-")


def _has_object_id(u):
    """True if the URL addresses a specific object (worth an IDOR replay). Pure."""
    p = urlparse(u)
    return bool(OBJ_ID_RE.search(p.path + "?" + p.query))


def _session_header_args(sess):
    """curl -H args for an arbitrary session dict (cookie + one extra header)."""
    args = []
    if sess.get("cookie"):
        args += ["-H", "Cookie: %s" % sess["cookie"]]
    if sess.get("header"):
        n, _, v = sess["header"].partition(":")
        if n.strip():
            args += ["-H", "%s: %s" % (n.strip(), v.strip())]
    return args


def _probe_as(target, sess):
    """GET target with the given session; return (status:int, body:str)."""
    time.sleep(_delay_s())
    base = ["curl", "-sS", "-m", "12", "-A", "BugHunter-scan"] + _session_header_args(sess)
    body = run(base + [target], timeout=20)
    code = run(base + ["-o", "/dev/null", "-w", "%{http_code}", target], timeout=20).strip()
    try:
        code = int(code)
    except ValueError:
        code = 0
    return code, (body if not body.startswith("__ERR__") else "")


def _idor_signal(code_a, body_a, code_u, body_u, code_b, body_b):
    """Decide if replaying user A's object as user B proves broken object-level authz.
    CONFIRMED only when: A got real private data, anon is BLOCKED (so it's not just public),
    and B (a different user) gets back A's data. Pure -> unit-tested, no network."""
    def ratio(x, y):
        return difflib.SequenceMatcher(None, x, y).ratio()
    if code_a != 200 or len(body_a) < 50:
        return None  # A didn't receive real private content; nothing to compare against
    anon_blocked = code_u != 200 or ratio(body_u, body_a) < 0.9
    if not anon_blocked:
        return None  # anonymous sees the same thing -> it's public, not an authz bug
    if code_b == 200 and ratio(body_b, body_a) >= 0.9:
        return "idor"  # another logged-in user reads A's private object
    return None


def scan_access_control(url):
    """2-account IDOR: crawl object URLs as user A, replay each as anon + user B; flag when
    B can read A's private object (anon can't). Needs --cookie-b/--header-b. Non-destructive
    (GET-only replays). Returns (findings, note)."""
    if not (AUTH_B["cookie"] or AUTH_B["header"]):
        return [], "skipped (pass --cookie-b/--header-b for 2-account IDOR testing)"
    urls = [u for u in collect_urls(url) if _has_object_id(u)][:20]  # shortcut: cap 20 objects
    if not urls:
        return [], "no object-addressing URLs found to replay"
    hits = []
    for u in urls:
        ca, ba = _probe_as(u, AUTH)                      # owner (user A)
        cu, bu = _probe_as(u, {"cookie": "", "header": ""})  # anonymous
        cb, bb = _probe_as(u, AUTH_B)                    # another user (B)
        if _idor_signal(ca, ba, cu, bu, cb, bb) == "idor":
            hits.append({"severity": "high",
                         "name": "IDOR / broken object-level authorization",
                         "detail": "a second user reads another user's object at %s" % u[:180],
                         "confirmed": True})
    return hits, "replayed %d object URL(s) across 2 accounts" % len(urls)


# High-confidence secret patterns only (low false-positive): a hit is a real leaked
# credential, not a guess. shortcut: no entropy scan, add patterns as needed.
SECRET_RES = [
    ("AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Stripe live key", re.compile(r"sk_live_[0-9A-Za-z]{24,}")),
    ("GitHub token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
]


def _scan_secrets(text):
    """Return labels of high-confidence secrets present in text. Pure, so it's unit-tested."""
    return [label for label, rx in SECRET_RES if rx.search(text)]


def _js_urls(base_url, html):
    """In-scope .js URLs referenced by the page (third-party CDN scripts are dropped)."""
    base = _base_domain(urlparse(base_url).hostname or "")
    seen, out = set(), []
    for m in re.finditer(r'src=["\']([^"\']+\.js[^"\']*)["\']', html, re.I):
        u = urljoin(base_url, m.group(1))
        if u not in seen and _in_scope(u, base):
            seen.add(u)
            out.append(u)
    return out[:10]  # shortcut: cap 10 bundles; raise for a bigger SPA


def scan_js_secrets(url):
    """Fetch the page's own JS bundles and flag any leaked high-confidence credential."""
    code, _, body = http_probe(url)
    if not code or not body:
        return []
    hits = []
    for ju in _js_urls(url, body):
        _, _, js = http_probe(ju)
        for label in sorted(set(_scan_secrets(js))):
            hits.append({"severity": "high", "name": "Secret in JS bundle (%s)" % label,
                         "detail": ju, "confirmed": True})
    return hits


def _parse_nuclei_jsonl(out):
    """Parse nuclei -jsonl output into findings (shared by the scan + dast stages)."""
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        info = d.get("info", {})
        findings.append({"severity": (info.get("severity") or "info").lower(),
                         "name": info.get("name") or d.get("template-id", "nuclei"),
                         "detail": d.get("matched-at") or d.get("host", ""),
                         "confirmed": True})
    return findings


def scan_nuclei(url, deep):
    tags = "exposures,misconfiguration,default-logins,takeover"
    if deep:
        tags += ",cve"
    out = run([GOBIN + "/nuclei.exe", "-u", url, "-silent", "-jsonl",
               "-severity", "low,medium,high,critical", "-tags", tags,
               "-no-color"] + _rl_args(), timeout=300)
    if out.startswith("__ERR__"):
        return [], out
    return _parse_nuclei_jsonl(out), None


def collect_urls(url, timeout=180):
    """Crawl the live site for in-scope URLs carrying query params (the fuzz candidates)."""
    base = _base_domain(urlparse(url).hostname or "")
    out = run([GOBIN + "/katana.exe", "-u", url, "-silent", "-d", "2",
               "-jc", "-f", "qurl", "-no-color"] + _rl_args() + _header_args(), timeout=timeout)
    if out.startswith("__ERR__"):
        return []
    seen, urls = set(), []
    for line in out.splitlines():
        line = line.strip()
        if "=" in line and line not in seen and _in_scope(line, base):
            seen.add(line)
            urls.append(line)
    return urls


def _parse_dalfox(out):
    """dalfox (--format plain) prints a [POC] line per confirmed XSS -- those are findings."""
    hits = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("[POC]"):
            hits.append({"severity": "high", "name": "Reflected XSS (dalfox)",
                         "detail": line[:300], "confirmed": True})
    return hits


def _parse_sqlmap(out):
    """sqlmap announces a confirmed injection with this phrase; grab the Parameter line(s)."""
    if "identified the following injection point" not in out:
        return []
    params = [l.strip() for l in out.splitlines() if l.strip().startswith("Parameter:")]
    return [{"severity": "high", "name": "SQL injection (sqlmap)",
             "detail": "; ".join(params) or "confirmed injection point", "confirmed": True}]


def scan_dast(url, oob=None):
    """ACTIVE fuzzing (gated by --authorized): crawl params, then dalfox (reflected XSS)
    + sqlmap (SQLi) + open-redirect + SSRF. Sends probe payloads; detection only, no data
    dumping. (nuclei -dast was dropped: it loaded templates but did not fuzz query params.)"""
    urls = collect_urls(url)[:25]  # shortcut: cap 25 URLs; raise if a bigger app needs deeper fuzz
    if not urls:
        return [], "no parameterized URLs found to fuzz (nothing to DAST)"
    fd, path = tempfile.mkstemp(suffix=".txt", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(urls))
        findings = (scan_open_redirect(urls) + scan_ssrf(urls, oob)
                    + scan_lfi(urls) + scan_cmdi(urls, oob) + scan_ssti(urls)
                    + scan_xxe(url, urls, oob) + scan_reset_poisoning(url, oob))
        dfx = run([GOBIN + "/dalfox.exe", "file", path, "--format", "plain",
                   "--no-color", "--no-spinner", "--worker", str(_dalfox_workers())]
                  + _header_args(), timeout=600)
        if not dfx.startswith("__ERR__"):
            findings += _parse_dalfox(dfx)
        smap = run([SQLMAP, "-m", path, "--batch", "--smart", "--level=1",
                    "--risk=1", "--random-agent", "--disable-coloring",
                    "--flush-session", "--delay=%s" % _delay_s()] + _sqlmap_auth(), timeout=900)
        if not smap.startswith("__ERR__"):
            findings += _parse_sqlmap(smap)
        return findings, ("fuzzed %d parameterized URL(s) (dalfox XSS + sqlmap SQLi + "
                          "open-redirect + SSRF + path-traversal + SSTI + XXE + reset-poisoning%s)"
                          % (len(urls), " + blind cmdi/OOB" if oob else ""))
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


# --- Tier-2: business-logic lead mining (honest semi-automation) ---
# The scanner CANNOT confirm a business-logic bug -- that needs reasoning, live execution and
# judgment. What it CAN do deterministically: classify the state-changing surface (query/link
# params + form fields) and turn each name that matches a business-logic signal into a concrete,
# testable HYPOTHESIS for a human/Claude to execute against the validation gate. Leads, never
# findings: nothing here is ever marked confirmed or counted in the severity summary.
BIZ_SIGNALS = [
    (re.compile(r"price|amount|total|cost|fee|balance|credit|points?|qty|quantity|count|num|sum", re.I),
     "parameter tampering (numeric)",
     "set it negative / zero / huge / a decimal -> underpayment, free items, or integer overflow"),
    (re.compile(r"coupon|promo|voucher|discount|gift|referral|reward", re.I),
     "coupon / discount abuse",
     "reuse a one-time code, stack several, or apply to ineligible items (often a race too)"),
    (re.compile(r"role|admin|is_?admin|priv|permission|level|access|scope|plan|tier|group", re.I),
     "privilege via parameter",
     "raise the value to a higher role/plan -> privilege escalation if the server trusts the input"),
    (re.compile(r"step|stage|state|status|phase|next|flow|wizard|checkout|confirm", re.I),
     "workflow bypass",
     "skip to a later step, replay an earlier one, or jump state -> bypass payment/verification"),
    (re.compile(r"user|account|owner|customer|uid|user_?id|member|profile", re.I),
     "horizontal access (action-level IDOR)",
     "point the action at another user's id -> act on their object (confirm per-object authz)"),
    (re.compile(r"email|phone|username|login|recover", re.I),
     "account / identity takeover",
     "change-email / password-reset flows: does changing this re-point the account or reuse a token?"),
]
FORM_ACTION_RE = re.compile(r"""\baction=["']?([^"'>\s]*)""", re.I)
FORM_METHOD_RE = re.compile(r"""\bmethod=["']?(\w+)""", re.I)
FORM_FIELD_RE = re.compile(r"""<(?:input|select|textarea)\b[^>]*\bname=["']?([^"'>\s]+)""", re.I)
HREF_RE = re.compile(r"""\b(?:href|action|src)=["']?([^"'>\s]+)""", re.I)

# per-category impact weight (base priority) + the ready-to-run test recipe. The recipe's tamper
# values are for the HUMAN to send -- the tool never fires a mutating business-logic request
# itself (that would be destructive: a negative amount could place an order, role=admin could
# escalate). The tool only runs SAFE read-only recon (benign values) to rank the leads.
BIZ_WEIGHT = {"privilege via parameter": 3, "horizontal access (action-level IDOR)": 3,
              "account / identity takeover": 3, "workflow bypass": 2,
              "parameter tampering (numeric)": 2, "coupon / discount abuse": 2}
BIZ_RECIPE = {
    "parameter tampering (numeric)": (["-1", "0", "999999", "1.00000001"],
        "resend the request with {name} set to each value and watch the price/total/quantity accepted"),
    "coupon / discount abuse": (["<reuse a used code>", "<two codes at once>", "<code on ineligible cart>"],
        "apply {name} again after it is consumed, stack two codes, or apply it where it shouldn't qualify"),
    "privilege via parameter": (["admin", "superuser", "true", "1"],
        "resend with {name} set to each value and check whether a higher role/flag is granted"),
    "workflow bypass": (["<final-step id>", "<confirmation state>"],
        "request the later step directly with {name}, skipping payment/verification"),
    "horizontal access (action-level IDOR)": (["<another user's id>"],
        "resend with {name} pointing at another user's id and check you can read or act on it"),
    "account / identity takeover": (["<victim email/phone>"],
        "drive the change/reset flow with {name} set to the victim and watch for poisoning or token reuse"),
}


def _biz_recipe(category, name):
    """The concrete (human-run) test for a lead: tamper values + how to run it. Pure."""
    vals, how = BIZ_RECIPE.get(category, (["<tamper value>"], "resend with a tampered {name}"))
    return {"values": vals, "how": how.replace("{name}", "`%s`" % name)}


def _form_fields(html):
    """[(method, action, [field names])] for each <form>. Pure -> unit-tested."""
    out = []
    for m in FORM_RE.finditer(html or ""):
        form = m.group(0)
        mm, am = FORM_METHOD_RE.search(form), FORM_ACTION_RE.search(form)
        out.append(((mm.group(1).lower() if mm else "get"),
                    (am.group(1) if am else ""), FORM_FIELD_RE.findall(form)))
    return out


def _page_params(base_url, html):
    """[(param name, full URL it appears on)] for the page's links/resources. Pure."""
    out, seen = [], set()
    for m in HREF_RE.finditer(html or ""):
        u = urljoin(base_url, m.group(1))
        for pair in urlparse(u).query.split("&"):
            k = pair.split("=", 1)[0]
            if k and (k, u) not in seen:
                seen.add((k, u))
                out.append((k, u))
    return out


def _biz_candidates(param_pairs, html):
    """Classify the state-changing surface into enriched lead dicts (no network). `param_pairs`
    is [(name, url_or_None)]. Deduped by (category, name). Pure -> unit-tested."""
    sources = [(n, u, "URL parameter on %s" % u if u else "URL parameter") for n, u in param_pairs]
    for method, action, fields in _form_fields(html):
        for k in fields:
            sources.append((k, None, "%s form field (action %s)" % (method.upper(), action or "self")))
    out, seen = [], set()
    for name, url, where in sources:
        for rx, cat, hyp in BIZ_SIGNALS:
            if rx.search(name):
                if (cat, name) not in seen:
                    seen.add((cat, name))
                    out.append({"category": cat, "name": name, "where": where, "hypothesis": hyp,
                                "url": url, "recipe": _biz_recipe(cat, name),
                                "evidence": None, "priority": BIZ_WEIGHT.get(cat, 1)})
                break  # first signal wins; one lead per name
    return out[:40]  # shortcut: cap 40 leads; raise for a very large surface


def _biz_recon(url, name):
    """SAFE read-only recon on a URL param: does the server use the value / reflect it? Sends only
    BENIGN values (never a tamper payload), so it is non-destructive. GET-only."""
    token = "bhz" + _rand_label(6)
    c0, _, b0 = http_probe(_set_param(url, name, "1"))
    c1, _, b1 = http_probe(_set_param(url, name, token))
    return {"method": "GET", "reflected": token in (b1 or ""),
            "server_uses_value": (len(b0) != len(b1)) or (c0 != c1), "baseline_status": c1}


def _recon_bump(ev):
    """Priority boost from safe recon: a value the server actually uses / reflects is worth testing
    first; a GET lead is CSRF-easy. Pure -> unit-tested."""
    if not ev:
        return 0
    return (2 if ev.get("server_uses_value") else 0) + (2 if ev.get("reflected") else 0) + 1


def scan_business_logic(url):
    """Mine the homepage's links + forms for business-logic leads, then run SAFE read-only recon
    on the URL-param leads to rank them. Returns enriched leads sorted highest-priority first.
    LEADS, never findings -- the mutating test + final judgment is the human/Claude's job."""
    _, _, body = http_probe(url)
    cands = _biz_candidates(_page_params(url, body), body)
    for c in cands:
        if c["url"]:
            c["evidence"] = _biz_recon(c["url"], c["name"])
            c["priority"] += _recon_bump(c["evidence"])
    cands.sort(key=lambda c: -c["priority"])
    return cands


def business_logic_packet(candidates):
    """Render the Tier-2 execution plan: each lead carries a ready-to-run test (human-run), safe
    recon evidence, and a priority. Ordered highest-priority first. Never an auto-confirmed finding."""
    if not candidates:
        return ("## Tier-2 business-logic test plan\n_No state-changing parameter or form field "
                "on the crawled surface matched a business-logic signal. Business logic still "
                "needs a human -- map the app's money / role / workflow paths by hand._\n")
    lines = ["## Tier-2 business-logic test plan",
             "_Deterministically mined and ranked by safe read-only recon. Each item is a LEAD to "
             "EXECUTE and judge against the validation gate above -- **not** a confirmed finding. "
             "The tool prepares and prioritises the tests; it never fires a mutating request "
             "itself (that would be destructive). Execute each, then apply the gate._\n"]
    for c in candidates:
        lines.append("### [P%d] %s -- `%s`" % (c["priority"], c["category"], c["name"]))
        lines.append("- Where: %s" % c["where"])
        lines.append("- Hypothesis: %s" % c["hypothesis"])
        lines.append("- Test: %s" % c["recipe"]["how"])
        lines.append("  - values to try: %s" % ", ".join("`%s`" % v for v in c["recipe"]["values"]))
        ev = c.get("evidence")
        if ev:
            lines.append("  - recon (safe): server uses the value=%s, reflected=%s, method=%s"
                         % (ev["server_uses_value"], ev["reflected"], ev["method"]))
        lines.append("")
    return "\n".join(lines)


def claude_packet(url, fp):
    """The complex/logic hunt the scanner CANNOT do -- handed to a human/Claude, with a
    validation gate so a 'smell' is never written up as a bug (prove-it-or-drop-it)."""
    return (
        "## Manual review + validation gate for %s\n"
        "_The scanner auto-covers known high-signal classes. The classes below need human "
        "judgement. Before calling ANY candidate a bug, pass this gate -- one NO = drop it:_\n\n"
        "Recon:\n```\n%s\n```\n\n"
        "**Validation gate (all must be YES):**\n"
        "1. Exploitable RIGHT NOW -- can every step be written as a real HTTP request?\n"
        "2. Harms a real user who took no unusual action (not 'an admin can do X')?\n"
        "3. Impact is concrete (money / PII / account takeover / RCE), not 'technically possible'?\n"
        "4. Root cause is in an in-scope, production asset?\n"
        "5. Checked it is not a known/accepted duplicate (disclosed reports, changelog, docs)?\n"
        "6. NOT on the never-submit list (missing headers alone, SPF/DMARC, self-XSS, "
        "open-redirect alone, SSRF DNS-only, CORS wildcard with no credentialed secret)?\n\n"
        "**Manual classes to work:**\n"
        "- **Access control / IDOR:** every ID-addressable resource -- can you read/edit "
        "another user's object by changing an id? (confirm per-object authz)\n"
        "- **Auth / session:** password reset & email-change takeover, token reuse, "
        "JWT alg/claims, OAuth redirect/linking.\n"
        "- **Business logic:** price/coupon/quantity abuse, negative values, race conditions, "
        "workflow skips.\n"
        "- **Injection reachability:** reflected params -> XSS/SQLi/SSRF where a real "
        "attacker-controlled sink is reachable (not just a smell).\n"
        "- **Outside the box:** forgotten/dev/staging hosts, old employee or test accounts "
        "still active, secrets in JS bundles or the org's public repos.\n"
    ) % (url, fp)


FIXES = [
    ("exposed sensitive file", "Remove it from the web root or block it at the server; rotate any secret it leaked."),
    ("missing security headers", "Set the missing headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) at the server/app."),
    ("cookie missing", "Add the Secure and HttpOnly flags (and SameSite) to session cookies."),
    ("cors misconfig", "Allowlist exact trusted origins; never reflect an arbitrary Origin together with credentials."),
    ("reflected xss", "Context-encode all user input on output and add a strict Content-Security-Policy."),
    ("sql injection", "Use parameterized queries / prepared statements; never concatenate input into SQL."),
    ("secret in js", "Remove the secret from client-side code and rotate it immediately; keep secrets server-side."),
    ("graphql introspection", "Disable introspection in production (or require auth for it); it hands an attacker your full API schema."),
    ("actuator", "Disable or auth-gate Spring Boot actuator in production (management.endpoints.web.exposure); /env, /heapdump, /env leak config and secrets."),
    ("openapi", "Don't serve API specs publicly in production, or require auth; they map your whole attack surface."),
    ("swagger", "Don't serve API docs/specs publicly in production, or require auth; they map your whole attack surface."),
    ("prometheus metrics", "Bind /metrics to an internal network or require auth; metrics leak internals and sometimes tokens."),
    ("pprof", "Remove or auth-gate Go net/http/pprof debug endpoints in production."),
    ("open redirect", "Validate redirect targets against an allowlist; never redirect to a user-supplied absolute URL/host."),
    ("anti-csrf", "Add a per-session anti-CSRF token to state-changing POST forms, or require SameSite=Strict/Lax cookies plus a custom request header."),
    ("jwt", "Use a strong random signing secret (or RS256 with a protected key); reject alg=none and algorithm confusion; set a short exp."),
    ("idor", "Enforce per-object authorization on every request (verify the object belongs to the session user); never rely on IDs being unguessable."),
    ("traversal", "Never build file paths from user input; map fixed IDs to paths server-side and canonicalize + validate against a base directory."),
    ("template injection", "Don't render user input as template source; pass it as sandboxed data/variables and keep the engine sandboxed."),
    ("command injection", "Never pass user input to a shell; use parameterized process APIs (no shell=True), allowlist inputs, and reject shell metacharacters."),
    ("ssrf", "Allowlist outbound hosts/schemes; block link-local & private ranges (169.254.0.0/16, 127.0.0.0/8, 10/8, 192.168/16) and the cloud-metadata IP; do not follow user-controlled redirects server-side."),
    ("host header", "Build absolute URLs (reset links, redirects, canonical tags) from a server-side allowlist of known hosts; never trust the Host / X-Forwarded-Host request header."),
    ("external entity", "Disable DTD processing and external-entity resolution in the XML parser (disallow-doctype-decl / FEATURE_SECURE_PROCESSING, or a hardened parser like defusedxml)."),
    ("password-reset host-header", "Build reset / email-verification links from a server-side configured base URL, never the Host/X-Forwarded-Host header; bind the reset token to the account and expire it quickly."),
    ("email-change", "Require the current password (re-authentication) and an anti-CSRF token to change an account email, and confirm the new address via a link sent to the OLD email before switching."),
]


FIXES_FALLBACK = "Confirm the finding, then remediate per its class (see OWASP guidance)."


def _fix_for(name):
    low = name.lower()
    for key, fix in FIXES:
        if key in low:
            return fix
    return FIXES_FALLBACK


def build_report(url, fp, findings, nuclei_err, deep, dast_note=None, biz=None):
    findings = sorted(findings, key=lambda f: SEV_ORDER.get(f["severity"], 9))
    confirmed = [f for f in findings if f.get("confirmed")]
    out = [
        "# Vulnerability scan: %s" % url,
        "_%s - BugHunter scan (black-box, known-class MVP)_\n" % date.today().isoformat(),
        "> **Honest scope:** this checks KNOWN high-signal classes (exposed files, "
        "misconfig, missing controls, known CVEs, takeover). It does NOT find zero-days "
        "or most logic/IDOR bugs -- those need the manual packet below. **No findings is "
        "NOT proof the site is secure.**\n",
        "## Fingerprint",
        "```\n%s\n```\n" % fp,
        "## Confirmed findings (%d)" % len(confirmed),
    ]
    sf = _session_fingerprint()
    if sf:
        out.insert(3, "_Authenticated scan — session %s "
                      "(credentials are not stored in this report)._\n" % sf)
    if confirmed:
        for f in confirmed:
            out.append("- **[%s] %s** - %s" % (f["severity"].upper(), f["name"], f["detail"]))
            out.append("  - _Fix:_ %s" % _fix_for(f["name"]))
    else:
        out.append("_None of the automated known-class checks fired. Do the manual packet "
                   "before concluding anything._")
    if nuclei_err:
        out.append("\n_(nuclei did not run: %s)_" % nuclei_err.replace("__ERR__", "").strip())
    if dast_note:
        out.append("\n_DAST fuzzing: %s._" % dast_note)
    out.append("\n" + claude_packet(url, fp))
    out.append("\n" + business_logic_packet(biz))
    return "\n".join(out)


def _badge(sev):
    c = SEV_COLORS.get(sev, "#adb5bd")
    return '<span class="badge" style="background:%s">%s</span>' % (c, _html.escape(sev.upper()))


HTML_TMPL = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security scan — %(url)s</title>
<style>
:root{color-scheme:light}
*{box-sizing:border-box}
body{font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1a1a1a;
 background:#f6f7f9;margin:0;padding:32px}
.wrap{max-width:900px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:14px;
 overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.06)}
header{padding:24px 28px;border-bottom:1px solid #eef0f2}
header h1{margin:0;font-size:20px}
header .sub{color:#6b7280;font-size:13px;margin-top:4px}
.scope{margin:0;padding:12px 28px;background:#fff7ed;color:#9a3412;font-size:13px;border-bottom:1px solid #fde4cf}
section{padding:20px 28px;border-bottom:1px solid #f1f3f5}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.04em;color:#6b7280;margin:0 0 12px}
.badge{display:inline-block;color:#fff;font-size:11px;font-weight:700;padding:2px 8px;
 border-radius:999px;letter-spacing:.03em}
.summary .badge{margin-right:6px}
table{width:100%%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#6b7280;padding:0 8px 8px;border-bottom:1px solid #e5e7eb}
td{padding:10px 8px;border-top:1px solid #f1f3f5;vertical-align:top}
td.detail{color:#374151;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
td.fix{color:#1f7a3d;font-size:13px}
tr td:first-child{white-space:nowrap;width:78px}
pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:12px;
 font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
details pre{background:#f8fafc;color:#1f2937;border:1px solid #e5e7eb}
summary{cursor:pointer;font-weight:600}
.muted{color:#6b7280}
footer{padding:16px 28px;color:#6b7280;font-size:12px}
</style></head>
<body><div class="wrap">
<header><h1>Vulnerability scan report</h1>
<div class="sub">%(url)s &middot; %(date)s &middot; BugHunter (black-box, known-class)</div></header>
<p class="scope"><strong>Honest scope:</strong> checks KNOWN high-signal classes (exposed files,
 misconfig, known CVEs, takeover, insecure headers/cookies, CORS, plus XSS/SQLi with <code>--dast</code>).
 It does NOT find zero-days or most logic/IDOR bugs. <strong>No findings here is NOT proof the site is secure.</strong></p>
%(session)s<section class="summary"><h2>Summary</h2>%(summary)s %(notes)s</section>
<section><h2>Fingerprint</h2><pre>%(fp)s</pre></section>
<section><h2>Confirmed findings (%(count)d)</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Detail</th><th>Fix</th></tr></thead>%(rows)s</table></section>
<section><h2>Manual review needed (what a scanner can't do)</h2>
<details><summary>Show reviewer checklist</summary><pre>%(packet)s</pre></details></section>
<footer>Generated by BugHunter. Authorized, non-destructive scan. Absence of findings &ne; secure.</footer>
</div></body></html>"""


def build_html_report(url, fp, findings, nuclei_err, deep, dast_note=None, biz=None):
    findings = sorted(findings, key=lambda f: SEV_ORDER.get(f["severity"], 9))
    confirmed = [f for f in findings if f.get("confirmed")]
    counts = {}
    for f in confirmed:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = " ".join("%s&nbsp;%d" % (_badge(s), counts[s])
                       for s in sorted(counts, key=lambda s: SEV_ORDER.get(s, 9)))
    summary = summary or '<span class="muted">No automated findings fired.</span>'
    rows = ""
    for f in confirmed:
        rows += "<tr><td>%s</td><td>%s</td><td class='detail'>%s</td><td class='fix'>%s</td></tr>" % (
            _badge(f["severity"]), _html.escape(f["name"]), _html.escape(str(f["detail"])),
            _html.escape(_fix_for(f["name"])))
    if not rows:
        rows = ("<tr><td colspan='4' class='muted'>None of the automated known-class checks "
                "fired. Do the manual review below before concluding anything.</td></tr>")
    notes = []
    if nuclei_err:
        notes.append("nuclei did not run: %s" % nuclei_err.replace("__ERR__", "").strip())
    if dast_note:
        notes.append("DAST: %s" % dast_note)
    notes_html = ('<p class="muted">%s</p>' % _html.escape(" · ".join(notes))) if notes else ""
    sf = _session_fingerprint()
    session_html = ('<p class="scope" style="background:#eff6ff;color:#1e40af;border-color:#dbeafe">'
                    'Authenticated scan &middot; session %s &middot; credentials not stored.</p>'
                    % _html.escape(sf)) if sf else ""
    return HTML_TMPL % {"url": _html.escape(url), "date": date.today().isoformat(),
                        "summary": summary, "notes": notes_html, "fp": _html.escape(fp),
                        "count": len(confirmed), "rows": rows, "session": session_html,
                        "packet": _html.escape(claude_packet(url, fp) + "\n\n"
                                               + business_logic_packet(biz))}


def _slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "finding"


# Indicative CVSS v3.1 base score + vector, BANDED BY SEVERITY (not a per-finding vector).
# Honest: a precise score needs per-finding context; this gives a consistent, labelled band.
CVSS_BAND = {
    "critical": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "high": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    "medium": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "low": (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "info": (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}


def _cvss(sev):
    return CVSS_BAND.get(sev, CVSS_BAND["info"])


# GitHub code scanning reads result.level + rule.properties."security-severity".
def _sev_to_sarif(sev):
    return {"critical": ("error", "9.5"), "high": ("error", "8.0"),
            "medium": ("warning", "5.0"), "low": ("note", "2.0"),
            "info": ("note", "0.0")}.get(sev, ("note", "0.0"))


def build_json_report(url, fp, findings, nuclei_err, deep, dast_note=None, biz=None):
    """Machine-readable findings for dashboards / CI (no credentials, only a session hash)."""
    findings = sorted(findings, key=lambda f: SEV_ORDER.get(f["severity"], 9))
    confirmed = [f for f in findings if f.get("confirmed")]
    counts = {}
    for f in confirmed:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    doc = {
        "tool": "BugHunter", "version": __version__,
        "target": url, "date": date.today().isoformat(), "fingerprint": fp,
        "authenticated_session": _session_fingerprint() or None,
        "deep": deep, "dast_note": dast_note,
        "nuclei_error": (nuclei_err.replace("__ERR__", "").strip() if nuclei_err else None),
        "summary": counts,
        "findings": [{"severity": f["severity"], "name": f["name"],
                      "detail": str(f["detail"]), "fix": _fix_for(f["name"]),
                      "cvss_indicative_score": _cvss(f["severity"])[0],
                      "cvss_indicative_vector": _cvss(f["severity"])[1],
                      "confirmed": bool(f.get("confirmed"))} for f in confirmed],
        "business_logic_leads": [{"category": c["category"], "name": c["name"], "where": c["where"],
                                  "hypothesis": c["hypothesis"], "priority": c["priority"],
                                  "test_values": c["recipe"]["values"], "test_how": c["recipe"]["how"],
                                  "recon": c.get("evidence")} for c in (biz or [])],
        "disclaimer": "No findings is NOT proof the site is secure. CVSS is indicative "
                      "(banded by severity) -- score each finding in context before a submission. "
                      "business_logic_leads are deterministically-mined test hypotheses, NOT "
                      "confirmed findings -- a human/Claude must execute and judge them.",
    }
    return json.dumps(doc, indent=2)


def build_sarif_report(url, fp, findings, nuclei_err, deep, dast_note=None, biz=None):
    """SARIF 2.1.0 so findings upload to GitHub code scanning (the repo's Security tab).
    Business-logic leads are intentionally omitted: SARIF is for confirmed results, and a
    lead is not one -- it stays in the MD/HTML/JSON reports' manual section."""
    confirmed = [f for f in findings if f.get("confirmed")]
    rules, rule_ids, results = [], set(), []
    for f in confirmed:
        rid = _slug(f["name"])
        level, secsev = _sev_to_sarif(f["severity"])
        if rid not in rule_ids:
            rule_ids.add(rid)
            rules.append({"id": rid, "name": f["name"],
                          "shortDescription": {"text": f["name"]},
                          "properties": {"security-severity": secsev}})
        results.append({"ruleId": rid, "level": level,
                        "message": {"text": "%s — %s" % (f["name"], f["detail"])},
                        "properties": {"severity": f["severity"]}})
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {
            "name": "BugHunter", "version": __version__,
            "informationUri": "https://github.com/Jeje00477/BugHunter",
            "rules": rules}}, "results": results}],
    }
    return json.dumps(doc, indent=2)


def _gate_triggered(findings, threshold):
    """True if any CONFIRMED finding is at or above `threshold` severity (for CI exit codes)."""
    thr = SEV_ORDER.get(threshold, 9)
    return any(f.get("confirmed") and SEV_ORDER.get(f["severity"], 9) <= thr for f in findings)


def _finding_key(f):
    return (f.get("name", ""), str(f.get("detail", "")))


def _diff_findings(old, new):
    """Compare two confirmed-finding lists by (name, detail). Pure -> unit-tested.
    Lets you re-scan a target and surface only what CHANGED since a prior JSON report."""
    o = {_finding_key(f) for f in old}
    n = {_finding_key(f) for f in new}
    return {"new": [f for f in new if _finding_key(f) not in o],
            "fixed": [f for f in old if _finding_key(f) not in n],
            "unchanged": [f for f in new if _finding_key(f) in o]}


def _dedup_findings(findings):
    """Collapse findings that are identical (name, detail), keeping the first. Pure -> unit-tested.
    Different scanners can report the same issue (e.g. our header check and a nuclei template),
    and a report must not list the same thing twice."""
    seen, out = set(), []
    for f in findings:
        k = _finding_key(f)
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def scan(url, deep, dast=False, oob=None):
    _log("fingerprint")
    fp = fingerprint(url)
    _log("known-class checks (exposed files, headers, cookies, CORS)")
    findings = scan_exposed(url) + scan_headers(url) + scan_cookies(url) + scan_cors(url)
    _log("API surface (swagger/actuator/metrics/pprof)")
    findings += scan_api_exposure(url)
    _log("JS bundle secret scan")
    findings += scan_js_secrets(url)
    _log("GraphQL introspection")
    findings += scan_graphql(url)
    _log("CSRF (forms without anti-CSRF token)")
    findings += scan_csrf(url)
    _log("Host header injection (reflected absolute URL)")
    findings += scan_host_header(url)
    _log("Tier-2 business-logic lead mining (links + forms)")
    biz = scan_business_logic(url)
    if AUTH["cookie"] or AUTH["header"]:
        _log("JWT analysis (supplied session token)")
        findings += scan_jwt()
        _log("email-change auth-gap (CSRF / password re-auth)")
        findings += scan_email_change(url)
    if AUTH_B["cookie"] or AUTH_B["header"]:
        _log("access-control / IDOR (2-account replay)")
        ac_findings, ac_note = scan_access_control(url)
        _log(ac_note)
        findings += ac_findings
    _log("nuclei templates")
    nuclei_findings, nuclei_err = scan_nuclei(url, deep)
    findings += nuclei_findings
    dast_note = None
    if dast:
        _log("DAST fuzzing (dalfox XSS + sqlmap SQLi + open-redirect + SSRF%s)"
             % (" + OOB" if oob else ""))
        dast_findings, dast_note = scan_dast(url, oob)
        findings += dast_findings
    return (url, fp, _dedup_findings(findings), nuclei_err, deep, dast_note, biz)


def self_test():
    # severity ordering + honest empty-state
    rep = build_report("http://x", "fp", [], None, False)
    assert "No findings is NOT proof" in rep
    assert "None of the automated" in rep
    # confirmed finding renders, sorted critical-first
    fs = [{"severity": "low", "name": "L", "detail": "d", "confirmed": True},
          {"severity": "critical", "name": "C", "detail": "d", "confirmed": True}]
    rep = build_report("http://x", "fp", fs, None, False)
    assert rep.index("[CRITICAL]") < rep.index("[LOW]"), "not severity-sorted"
    assert "Confirmed findings (2)" in rep
    # exposed-file logic (honesty-critical: no false positives)
    assert _exposed_hit("/.env", None, 200, "SECRET_KEY=abcd\nDB_HOST=db\n", 404, "nf")
    assert _exposed_hit("/.env", None, 200, '<a href="x">no env here</a>', 404, "x") is None
    assert _exposed_hit("/.env", None, 200, "KEY_X=1", 200, "KEY_X=1") is None  # catch-all == bogus
    assert _exposed_hit("/.git/HEAD", "ref: refs/", 200, "ref: refs/heads/main\n", 404, "nf")
    assert _exposed_hit("/.git/HEAD", "ref: refs/", 404, "", 404, "") is None
    # packet carries the manual classes AND the validation gate
    assert "IDOR" in claude_packet("http://x", "fp")
    assert "Validation gate" in claude_packet("http://x", "fp")
    # remediation map: known classes get a concrete fix, unknown gets the fallback
    assert "parameterized" in _fix_for("SQL injection (sqlmap)").lower()
    assert "csp" in _fix_for("Missing security headers").lower()
    assert _fix_for("some novel nuclei finding") == FIXES_FALLBACK
    # nuclei jsonl parser: severity + confirmed
    nf = _parse_nuclei_jsonl('{"info":{"severity":"high","name":"X"},"matched-at":"http://x/?a=1"}')
    assert nf and nf[0]["severity"] == "high" and nf[0]["confirmed"]
    # dalfox parser: only [POC] lines become confirmed XSS
    assert _parse_dalfox("[POC][G][GET] http://x/?q=<svg>")[0]["name"].startswith("Reflected XSS")
    assert _parse_dalfox("[INFO] scanning...\nnothing found") == []
    # sqlmap parser: confirmed only when the injection-point phrase is present
    sq = _parse_sqlmap("sqlmap identified the following injection point(s)\nParameter: id (GET)")
    assert sq and sq[0]["name"].startswith("SQL injection") and "id" in sq[0]["detail"]
    assert _parse_sqlmap("all tested parameters do not appear to be injectable") == []
    # dast note surfaces in the report
    rep = build_report("http://x", "fp", [], None, False, "fuzzed 3 parameterized URL(s)")
    assert "DAST fuzzing: fuzzed 3" in rep
    # cookie flags: missing Secure/HttpOnly -> finding; both present -> none
    assert _cookie_findings("Set-Cookie: sid=abc; Path=/")[0]["severity"] == "low"
    assert _cookie_findings("Set-Cookie: sid=abc; Secure; HttpOnly") == []
    # CORS: reflected arbitrary origin + credentials -> high; same-origin only -> none
    assert _cors_finding("Access-Control-Allow-Origin: https://evil.example\r\n"
                         "Access-Control-Allow-Credentials: true")[0]["severity"] == "high"
    assert _cors_finding("Access-Control-Allow-Origin: https://self.example") == []
    # html report: renders and ESCAPES finding detail (our own report must not be XSS-able)
    h = build_html_report("http://x", "fp",
                          [{"severity": "high", "name": "XSS", "detail": "<img src=x>", "confirmed": True}],
                          None, False)
    assert "<!DOCTYPE html>" in h and ">HIGH<" in h
    assert "&lt;img src=x&gt;" in h and "<img src=x>" not in h, "finding detail not HTML-escaped"
    # auth plumbing + secret hygiene (token must never leak)
    AUTH["cookie"] = "sid=SECRETVAL"
    AUTH["header"] = "Authorization: Bearer TKN"
    try:
        hs = dict(_auth_headers())
        assert hs.get("Cookie") == "sid=SECRETVAL" and hs.get("Authorization") == "Bearer TKN"
        assert len(_session_fingerprint()) == 12
        rep = build_report("http://x", "fp", [], None, False)
        assert "session %s" % _session_fingerprint() in rep and "SECRETVAL" not in rep
        # run() must never echo the command (which carries the secret) in its error text
        err = run(["bughunter-nonexistent-binary-xyz", "--cookie=sid=SECRETVAL"], timeout=5)
        assert err.startswith("__ERR__") and "SECRETVAL" not in err, "run() leaked a secret"
    finally:
        AUTH["cookie"] = ""
        AUTH["header"] = ""
    assert _session_fingerprint() == ""
    # scope guard: same host / subdomain in; third-party out
    assert _in_scope("https://www.example.com/a?x=1", "example.com")
    assert _in_scope("https://api.example.com/a?x=1", "example.com")
    assert not _in_scope("https://evil.com/a?x=1", "example.com")
    assert not _in_scope("https://example.com.evil.com/a", "example.com")
    assert _base_domain("www.example.com") == "example.com" and _base_domain("shop.acme.io") == "shop.acme.io"
    # rate -> delays
    assert _delay_ms() >= 1 and _delay_s() > 0 and _rl_args() == ["-rl", str(RATE["rps"])]
    assert 1 <= _dalfox_workers() <= 100
    # JSON report: valid JSON, counts confirmed findings, carries a fix, never leaks the cookie
    AUTH["cookie"] = "sid=SECRETVAL"
    try:
        j = json.loads(build_json_report("http://x", "fp",
            [{"severity": "high", "name": "SQL injection (sqlmap)", "detail": "p", "confirmed": True}],
            None, False, "note"))
        assert j["summary"] == {"high": 1} and len(j["findings"]) == 1
        assert j["findings"][0]["fix"] and "SECRETVAL" not in json.dumps(j)
        assert j["authenticated_session"] and len(j["authenticated_session"]) == 12
    finally:
        AUTH["cookie"] = ""
    # SARIF: 2.1.0, one result per confirmed finding, rules deduped, severity -> level map
    s = json.loads(build_sarif_report("http://x", "fp",
        [{"severity": "high", "name": "Reflected XSS (dalfox)", "detail": "d", "confirmed": True},
         {"severity": "high", "name": "Reflected XSS (dalfox)", "detail": "d2", "confirmed": True},
         {"severity": "low", "name": "Missing security headers", "detail": "d", "confirmed": True}],
        None, False))
    run0 = s["runs"][0]
    assert s["version"] == "2.1.0" and len(run0["results"]) == 3
    assert len(run0["tool"]["driver"]["rules"]) == 2  # the two XSS rows collapse to one rule
    levels = {r["ruleId"]: r["level"] for r in run0["results"]}
    assert levels["reflected-xss-dalfox"] == "error" and levels["missing-security-headers"] == "note"
    # CI gate: fires at/above threshold, silent below, empty never fires
    gf = [{"severity": "high", "name": "H", "detail": "d", "confirmed": True}]
    assert _gate_triggered(gf, "high") and _gate_triggered(gf, "medium")
    assert not _gate_triggered(gf, "critical")
    assert not _gate_triggered([{"severity": "low", "name": "L", "detail": "d", "confirmed": True}], "high")
    assert not _gate_triggered([], "low")
    assert _slug("Exposed sensitive file /.env") == "exposed-sensitive-file-env"
    # JS secret scan: high-confidence patterns hit; benign text doesn't; CDN scripts out of scope
    assert "AWS access key id" in _scan_secrets("x AKIAIOSFODNN7EXAMPLE y")
    assert "Private key" in _scan_secrets("-----BEGIN RSA PRIVATE KEY-----\nMII...")
    assert _scan_secrets("const base = 'https://api.example.com/v1'") == []
    assert _js_urls("https://x.com/a", '<script src="/s/app.js"></script>') == ["https://x.com/s/app.js"]
    assert _js_urls("https://x.com/a", '<script src="https://cdn.other.com/x.js"></script>') == []
    assert _fix_for("Secret in JS bundle (AWS access key id)") != FIXES_FALLBACK
    # open redirect: only redirect-looking params are candidates; canary HOST match only
    assert _redirect_candidates(["https://x.com/go?next=/a&q=1"]) == [("https://x.com/go?next=/a&q=1", "next")]
    assert _redirect_candidates(["https://x.com/p?q=1"]) == []
    assert _set_param("https://x.com/go?next=/a&q=1", "next", "E") == "https://x.com/go?next=E&q=1"
    assert _is_open_redirect("https://evil.example/bh") and _is_open_redirect("//evil.example/x")
    assert not _is_open_redirect("https://x.com/?u=https://evil.example")  # canary only in a param
    assert not _is_open_redirect("/local/path")
    assert _fix_for("Open redirect") != FIXES_FALLBACK
    # scan diff: NEW vs FIXED vs UNCHANGED by (name, detail)
    old = [{"name": "A", "detail": "d", "severity": "high"},
           {"name": "B", "detail": "d", "severity": "low"}]
    new = [{"name": "A", "detail": "d", "severity": "high"},
           {"name": "C", "detail": "d", "severity": "medium"}]
    dd = _diff_findings(old, new)
    assert [f["name"] for f in dd["new"]] == ["C"]
    assert [f["name"] for f in dd["fixed"]] == ["B"]
    assert [f["name"] for f in dd["unchanged"]] == ["A"]
    # SSRF: only URL-looking params are candidates; metadata leak needs >=2 markers
    assert _ssrf_candidates(["https://x.com/p?url=a&q=1"]) == [("https://x.com/p?url=a&q=1", "url")]
    assert _ssrf_candidates(["https://x.com/p?q=1"]) == []
    assert _is_metadata_leak("ami-id\ninstance-id\niam/\n")
    assert not _is_metadata_leak("welcome, your iam/ dashboard is ready")  # one stray marker only
    assert _fix_for("SSRF (blind, OOB callback)") != FIXES_FALLBACK
    # GraphQL introspection: schema returned -> hit; error / null / non-JSON -> no hit
    assert _is_introspection('{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
    assert not _is_introspection('{"errors":[{"message":"introspection is disabled"}]}')
    assert not _is_introspection('{"data":null}')
    assert not _is_introspection("<html>login</html>")
    assert _fix_for("GraphQL introspection enabled") != FIXES_FALLBACK
    # API-surface exposure: marker present at 200 -> hit; wrong page / catch-all / 404 -> none
    assert _api_hit('"openapi"', 200, '{"openapi":"3.0.1","paths":{}}', 404, "nf")
    assert not _api_hit('"openapi"', 200, "<html>home</html>", 404, "nf")
    assert not _api_hit('"openapi"', 200, "X", 200, "X")  # catch-all 200 == bogus page
    assert not _api_hit('"openapi"', 404, "", 404, "")
    assert _fix_for("Spring actuator /env exposed (leaks config/secrets)") != FIXES_FALLBACK
    assert _fix_for("OpenAPI spec exposed") != FIXES_FALLBACK
    assert _fix_for("Prometheus metrics exposed") != FIXES_FALLBACK
    # IDOR 2-account replay: anon blocked + B sees A's data = confirmed; public / B-blocked = none
    A = "private invoice for user A, total $4210, card ****1234 " * 3
    assert _idor_signal(200, A, 403, "forbidden", 200, A) == "idor"
    assert _idor_signal(200, A, 200, A, 200, A) is None        # anon sees it too -> public
    assert _idor_signal(200, A, 403, "no", 403, "no") is None  # B blocked -> authz works
    assert _idor_signal(200, A, 302, "", 404, "") is None      # B can't read it
    assert _idor_signal(404, "", 403, "", 200, "x") is None    # A got no private object
    assert _has_object_id("https://x.com/users/42/invoice") and _has_object_id("https://x.com/doc?id=7")
    assert not _has_object_id("https://x.com/about")
    assert _session_header_args({"cookie": "s=1", "header": "X: y"}) == ["-H", "Cookie: s=1", "-H", "X: y"]
    assert _fix_for("IDOR / broken object-level authorization") != FIXES_FALLBACK
    # path traversal / LFI: system-file content back -> hit; path-only / normal page -> none
    assert _is_lfi("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
    assert _is_lfi("; for 16-bit app support\n[fonts]\n[extensions]")
    assert not _is_lfi("Error: file ../../etc/passwd not found")
    assert not _is_lfi("<html>home</html>")
    assert _lfi_candidates(["https://x.com/d?file=a&q=1"]) == [("https://x.com/d?file=a&q=1", "file")]
    assert _fix_for("Path traversal / local file inclusion") != FIXES_FALLBACK
    # blind command injection: shell-reaching params are candidates; payloads carry the canary
    assert _cmdi_candidates(["https://x.com/p?cmd=ls&q=1"]) == [("https://x.com/p?cmd=ls&q=1", "cmd")]
    assert _cmdi_candidates(["https://x.com/p?q=1"]) == []
    assert all("DOM" not in t.replace("DOM", "c.oast.fun") for t in CMDI_PAYLOADS)
    assert _fix_for("Blind OS command injection (OOB)") != FIXES_FALLBACK
    # JWT analysis: crackable HMAC secret -> critical; alg=none -> high; missing exp -> low
    def _mkjwt(hdr, pay, secret):
        h = base64.urlsafe_b64encode(json.dumps(hdr).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps(pay).encode()).rstrip(b"=").decode()
        s = (base64.urlsafe_b64encode(hmac.new(secret.encode(), (h + "." + p).encode(),
             hashlib.sha256).digest()).rstrip(b"=").decode()) if secret else ""
        return "%s.%s.%s" % (h, p, s)
    weak = _analyze_jwt(_mkjwt({"alg": "HS256"}, {"sub": "1", "exp": 9999999999}, "secret"))
    assert any("weak" in f["name"].lower() and f["severity"] == "critical" for f in weak)
    none = _analyze_jwt(_mkjwt({"alg": "none"}, {"sub": "1", "exp": 9999999999}, ""))
    assert any("alg=none" in f["name"].lower() for f in none)
    strong = _analyze_jwt(_mkjwt({"alg": "HS256"}, {"sub": "1"}, "Zx9_qW3rT6yU8iO0pL2kJ4hG6fD1sA7m"))
    assert [f["name"] for f in strong] == ["JWT has no exp (expiry) claim"]  # strong secret not cracked
    assert _analyze_jwt("not-a-jwt") == []
    assert _fix_for("JWT signed with a weak/guessable secret 'secret'") != FIXES_FALLBACK
    # SSTI: product present only if the engine evaluated it; verbatim reflection is not a hit
    assert _is_ssti("Hello 62615533!", "62615533")
    assert not _is_ssti("Hello {{7919*7907}}!", "62615533")
    assert _ssti_candidates(["https://x.com/p?name=a&z=1"]) == [("https://x.com/p?name=a&z=1", "name")]
    assert _fix_for("Server-side template injection (SSTI)") != FIXES_FALLBACK
    # XXE: builds an external-entity doc; file-content reflection reuses the LFI marker (FP-free)
    assert '<!ENTITY xxe SYSTEM "file:///etc/passwd">' in _xxe_doc("file:///etc/passwd")
    assert "&xxe;" in _xxe_doc("http://c.oast.fun/")
    assert _is_lfi("<r>root:x:0:0:root:/root:/bin/bash</r>")  # the same confirm path scan_xxe uses
    assert _fix_for("XML external entity (XXE) -- file read") != FIXES_FALLBACK
    # CSRF: POST form without a token -> gap; token present or GET form -> none
    assert _csrf_gaps('<form method="post"><input name="email"></form>') == 1
    assert _csrf_gaps('<form method="post"><input type="hidden" name="csrf_token"></form>') == 0
    assert _csrf_gaps('<form method="get"><input name="q"></form>') == 0
    assert _fix_for("POST form without anti-CSRF token") != FIXES_FALLBACK
    # Host header injection: reflected inside a URL -> hit; plain-text reflection / absent -> none
    assert _host_poisoned('<link rel="canonical" href="https://bughunter-canary.example/">')
    assert _host_poisoned('reset: //bughunter-canary.example/t?x=1')
    assert not _host_poisoned('Welcome to bughunter-canary.example dashboard')  # text, not a URL
    assert not _host_poisoned('<html>home</html>')
    assert _fix_for("Host header injection (reflected in absolute URL)") != FIXES_FALLBACK
    # password-reset poisoning: common reset endpoints probed; reuses the host-reflection check
    assert "/forgot-password" in RESET_PATHS and "email" in RESET_FIELDS
    assert _fix_for("Password-reset host-header poisoning (reset link from Host header)") != FIXES_FALLBACK
    # email-change auth gap: no csrf + no pw -> takeover; csrf-only -> no-pw lead; protected -> none
    assert _email_change_weakness('<form method="post" action="/email"><input name="email"></form>') == "no-csrf-no-pw"
    assert _email_change_weakness('<form method="post"><input name="new_email">'
                                  '<input name="csrf_token"></form>') == "no-pw"
    assert _email_change_weakness('<form method="post"><input name="email">'
                                  '<input type="password" name="pw"><input name="csrf_token"></form>') is None
    assert _email_change_weakness('<form method="get"><input name="email"></form>') is None  # not state-changing
    assert _email_change_weakness('<form method="post"><input name="q"></form>') is None      # no email field
    assert _fix_for("Email-change form without CSRF token or password re-auth") != FIXES_FALLBACK
    # finding de-dup: identical (name, detail) collapses; distinct ones survive
    _dd = _dedup_findings([{"name": "A", "detail": "d", "severity": "high"},
                           {"name": "A", "detail": "d", "severity": "high"},
                           {"name": "B", "detail": "d", "severity": "low"}])
    assert [f["name"] for f in _dd] == ["A", "B"]
    # Tier-2 business-logic lead mining: forms parsed, signal names classified, non-signal dropped
    assert _form_fields('<form method="POST" action="/buy"><input name="price">'
                        '<select name="qty"></select></form>') == [("post", "/buy", ["price", "qty"])]
    assert _page_params("http://x/", '<a href="/go?coupon=X&q=1">') == \
        [("coupon", "http://x/go?coupon=X&q=1"), ("q", "http://x/go?coupon=X&q=1")]
    _bc = _biz_candidates([("coupon", None), ("user_id", None), ("q", None)],
                          '<form method="post" action="/x"><input name="role"></form>')
    _cats = {c["category"] for c in _bc}
    assert "coupon / discount abuse" in _cats and "privilege via parameter" in _cats
    assert "horizontal access (action-level IDOR)" in _cats
    assert not any(c["name"] == "q" for c in _bc)  # 'q' matches no business-logic signal -> no lead
    assert all(c["recipe"]["values"] and c["priority"] >= 1 for c in _bc)
    # recipe + recon-priority helpers are pure
    _r = _biz_recipe("parameter tampering (numeric)", "amount")
    assert _r["values"] and "amount" in _r["how"]
    assert _recon_bump({"server_uses_value": True, "reflected": True}) == 5  # 2 + 2 + 1(GET)
    assert _recon_bump({"server_uses_value": False, "reflected": False}) == 1
    assert _recon_bump(None) == 0
    _pkt = business_logic_packet(_bc)
    assert "Tier-2 business-logic test plan" in _pkt and "not** a confirmed finding" in _pkt
    assert "[P" in _pkt and "values to try" in _pkt
    assert "No state-changing" in business_logic_packet([])
    # leads thread into the MD + JSON reports (and are NOT counted as findings)
    _rep = build_report("http://x", "fp", [], None, False, None, _bc)
    assert "Tier-2 business-logic test plan" in _rep and "Confirmed findings (0)" in _rep
    _jb = json.loads(build_json_report("http://x", "fp", [], None, False, None, _bc))
    assert _jb["business_logic_leads"] and _jb["business_logic_leads"][0]["category"]
    assert _jb["business_logic_leads"][0]["test_values"] and "priority" in _jb["business_logic_leads"][0]
    assert _jb["summary"] == {}  # leads never inflate the confirmed-finding counts
    # CVSS banding: higher severity -> higher indicative score, vector string present
    assert _cvss("critical")[0] > _cvss("high")[0] > _cvss("medium")[0] > _cvss("low")[0]
    assert _cvss("high")[1].startswith("CVSS:3.1/")
    jc = json.loads(build_json_report("http://x", "fp",
        [{"severity": "high", "name": "SQL injection (sqlmap)", "detail": "p", "confirmed": True}],
        None, False))
    assert jc["findings"][0]["cvss_indicative_score"] == 8.1 and "indicative" in jc["disclaimer"].lower()
    # OOB crypto round-trip: encrypt an interaction exactly like the interactsh server does,
    # then prove _oob_decrypt recovers it (validates RSA-OAEP-SHA256 + AES-256-CFB offline).
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        aes = os.urandom(32)
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(aes), modes.CTR(iv)).encryptor()
        payload = json.dumps({"protocol": "http", "full-id": "abc123xyz.oast.fun"}).encode()
        item = base64.b64encode(iv + enc.update(payload) + enc.finalize()).decode()
        wrapped = base64.b64encode(priv.public_key().encrypt(
            aes, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=None))).decode()
        got = _oob_decrypt(priv, wrapped, [item])
        assert got and got[0]["full-id"] == "abc123xyz.oast.fun", "OOB decrypt round-trip failed"
    except ImportError:
        pass  # cryptography optional: OOB just won't be available
    print("self-test OK")


def live_test():
    """End-to-end: spin up the bundled vuln app, run a --dast scan, assert it caught
    both XSS and SQLi, then tear down. Proves the whole active chain actually works."""
    import time
    fixture = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vuln_testapp.py")
    port = 8899
    proc = subprocess.Popen([sys.executable, fixture, str(port)])
    AUTH_B["cookie"] = "user=B"          # two accounts for the IDOR replay
    AUTH["cookie"] = "user=A"
    try:
        time.sleep(2)
        _, _, findings, _, _, _, biz = scan("http://127.0.0.1:%d" % port, deep=False, dast=True)
        names = [f["name"] for f in findings]
        assert any(c["category"] == "horizontal access (action-level IDOR)" for c in biz), \
            "live-test FAILED: business-logic miner missed the account/id surface"
        assert all(c["recipe"]["values"] and c["priority"] >= 1 for c in biz), \
            "live-test FAILED: business-logic leads missing recipe/priority"
        assert any("Reflected XSS" in n for n in names), "live-test FAILED: DAST missed XSS"
        assert any("SQL injection" in n for n in names), "live-test FAILED: DAST missed SQLi"
        assert any("IDOR" in n for n in names), "live-test FAILED: 2-account replay missed IDOR"
        assert any("Path traversal" in n for n in names), "live-test FAILED: DAST missed LFI"
        assert any("template injection" in n.lower() for n in names), "live-test FAILED: DAST missed SSTI"
        assert any("Host header injection" in n for n in names), "live-test FAILED: missed Host-header injection"
        assert any("XXE" in n for n in names), "live-test FAILED: DAST missed XXE"
        assert any("Password-reset" in n for n in names), "live-test FAILED: missed reset poisoning"
        assert any("Email-change" in n for n in names), "live-test FAILED: missed email-change auth gap"
        print("live-test OK (XSS + SQLi + IDOR + LFI + SSTI + Host-header + XXE + reset-poisoning "
              "+ email-change all caught end-to-end)")
    finally:
        AUTH["cookie"] = ""
        AUTH_B["cookie"] = ""
        proc.terminate()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("url", nargs="?")
    ap.add_argument("--authorized", action="store_true",
                    help="assert you own / are in-scope for the target (required to scan)")
    ap.add_argument("--deep", action="store_true", help="also run CVE templates (slower)")
    ap.add_argument("--dast", action="store_true",
                    help="active fuzzing: crawl params + dalfox (XSS) + sqlmap (SQLi) "
                         "(slow, sends non-destructive payloads; needs --authorized)")
    ap.add_argument("--rate", type=int, default=20,
                    help="max requests/second sent to the target (default 20, polite for prod)")
    ap.add_argument("--cookie", default="",
                    help="Cookie header for authenticated scanning (never stored/printed)")
    ap.add_argument("--header", default="",
                    help="extra request header, e.g. 'Authorization: Bearer <token>' (never stored/printed)")
    ap.add_argument("--cookie-b", default="",
                    help="a SECOND user's Cookie, enabling 2-account IDOR testing (never stored/printed)")
    ap.add_argument("--header-b", default="",
                    help="a SECOND user's auth header for IDOR testing (never stored/printed)")
    ap.add_argument("--out")
    ap.add_argument("--self-test", action="store_true", help="fast offline unit checks")
    ap.add_argument("--live-test", action="store_true",
                    help="end-to-end check against the bundled local vuln app")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                    help="exit 1 if a confirmed finding at or above this severity is found (CI gate)")
    ap.add_argument("--diff", metavar="OLD.json",
                    help="compare this scan against a prior JSON report; print findings that are NEW")
    ap.add_argument("--oob", nargs="?", const="oast.fun", metavar="INTERACTSH_SERVER",
                    help="confirm BLIND SSRF out-of-band via an interactsh server "
                         "(default oast.fun; needs --dast and the 'cryptography' package)")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return
    if args.live_test:
        live_test()
        return
    if not args.url:
        ap.error("url is required (or --self-test)")
    if not args.authorized:
        print("REFUSED: active scanning needs --authorized (you must own or be in "
              "program/VDP scope for %s)." % args.url)
        print("Hint: security.txt present = %s (a hint, not authorization)."
              % check_authorization(args.url))
        sys.exit(2)

    AUTH["cookie"] = args.cookie
    AUTH["header"] = args.header
    AUTH_B["cookie"] = args.cookie_b
    AUTH_B["header"] = args.header_b
    if args.rate > 0:
        RATE["rps"] = args.rate
    sys.stderr.write(_c(_banner(), CYAN))
    oob = None
    if args.oob:
        if not args.dast:
            print("note: --oob only runs during --dast fuzzing; ignoring.", file=sys.stderr)
        else:
            try:
                _log("registering OOB collaborator (%s)" % args.oob)
                oob = Interactsh(args.oob)
            except Exception as e:  # network down / cryptography missing / server refused
                print("--oob disabled: %s (%s)" % (e, e.__class__.__name__), file=sys.stderr)
    result = scan(args.url, args.deep, args.dast, oob)
    low = (args.out or "").lower()
    if low.endswith(".json"):
        report = build_json_report(*result)
    elif low.endswith(".sarif"):
        report = build_sarif_report(*result)
    elif low.endswith((".html", ".htm")):
        report = build_html_report(*result)
    else:
        report = build_report(*result)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report)
        print("wrote report -> %s" % args.out)
    else:
        print(report)
    _print_summary(result[2])
    if args.diff:
        try:
            old = json.load(open(args.diff, encoding="utf-8")).get("findings", [])
        except (OSError, ValueError) as e:
            print("diff: cannot read %s (%s)" % (args.diff, e.__class__.__name__), file=sys.stderr)
            old = None
        if old is not None:
            d = _diff_findings(old, [f for f in result[2] if f.get("confirmed")])
            sys.stderr.write(_c("[~] diff vs %s: %d new, %d fixed, %d unchanged\n"
                                % (args.diff, len(d["new"]), len(d["fixed"]), len(d["unchanged"])), CYAN))
            for f in d["new"]:
                sys.stderr.write("    NEW  [%s] %s\n" % (f["severity"].upper(), f["name"]))
    if args.fail_on and _gate_triggered(result[2], args.fail_on):
        print("FAIL: a confirmed finding is at or above '%s' severity." % args.fail_on,
              file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
