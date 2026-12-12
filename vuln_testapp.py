#!/usr/bin/env python3
"""Deliberately vulnerable localhost app -- the DAST regression fixture (authorized: own app).
Used by `scan.py --live-test` to prove the scanner actually catches bugs.
  /search?q=   reflected XSS (raw echo into HTML)
  /item?id=    error-based SQLi (string-concat into a sqlite query)
  /account?id= IDOR: any logged-in user reads any account (no per-object authz); anon blocked
  /download?file= path traversal / LFI (opens a user-supplied path with no sanitization)
  /ping?host=     OS command injection (user input into a shell command)
  /greet?name=    SSTI (user input rendered as template source, {{expr}} evaluated)
  /  (homepage)   Host header injection: builds a canonical link from the Host header
  /xmlrpc.php (POST) XXE: resolves external SYSTEM entities (reads the referenced file)
  /forgot-password (POST) builds the reset link from the Host header -> reset poisoning
  /settings      email-change form with no CSRF token and no password re-auth (takeover)
Run standalone: python vuln_testapp.py 8899
"""
import os
import re
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE items(id INTEGER, name TEXT)")
DB.executemany("INSERT INTO items VALUES(?,?)", [(1, "gin"), (2, "juice"), (3, "tonic")])
DB.commit()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode("utf-8", "replace"))

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/search":
            term = (q.get("q") or [""])[0]
            # VULN: raw reflection, no escaping -> reflected XSS
            self._send(200, "<html><body><h1>Results for %s</h1></body></html>" % term)
        elif u.path == "/item":
            iid = (q.get("id") or ["1"])[0]
            # VULN: string concat into SQL -> error-based SQLi
            sql = "SELECT name FROM items WHERE id = '%s'" % iid
            try:
                rows = DB.execute(sql).fetchall()
                self._send(200, "<html><body>item: %s</body></html>" % rows)
            except Exception as e:
                self._send(500, "<html><body>SQL error: %s</body></html>" % e)
        elif u.path == "/account":
            cookie = self.headers.get("Cookie", "")
            if "user=" not in cookie:
                self._send(403, "<html><body>login required</body></html>")
                return
            aid = (q.get("id") or ["1001"])[0]
            # VULN: returns the account regardless of which user is logged in -> IDOR
            self._send(200, "<html><body>Account %s — holder: Jane Doe, "
                            "balance: $42,105.00, card ending 1234, "
                            "SSN ***-**-6789</body></html>" % aid)
        elif u.path == "/settings":
            if "user=" not in self.headers.get("Cookie", ""):
                self._send(403, "<html><body>login required</body></html>")
                return
            # VULN: email-change form has no anti-CSRF token and no password re-auth -> takeover
            self._send(200, '<html><body><h1>Account settings</h1>'
                            '<form method="post" action="/account/email">'
                            '<input name="email" type="email"><button>Save</button>'
                            '</form></body></html>')
        elif u.path == "/download":
            fn = (q.get("file") or [""])[0]
            # VULN: opens a user-supplied path, no sanitization -> path traversal / LFI
            try:
                with open(fn, "r", encoding="utf-8", errors="replace") as fh:
                    self._send(200, "<pre>%s</pre>" % fh.read(4096))
            except Exception:
                self._send(404, "<html><body>file not found</body></html>")
        elif u.path == "/ping":
            host = (q.get("host") or ["127.0.0.1"])[0]
            # VULN: user input concatenated into a shell command -> OS command injection
            os.system(("ping -n 1 " if os.name == "nt" else "ping -c 1 ") + host)
            self._send(200, "<html><body>pinged</body></html>")
        elif u.path == "/greet":
            name = (q.get("name") or ["guest"])[0]
            # VULN: user input rendered as template source -> SSTI ({{expr}} is eval'd)
            def _ev(m):
                try:
                    return str(eval(m.group(1), {"__builtins__": {}}))
                except Exception:
                    return m.group(0)
            self._send(200, "<html><body>%s</body></html>"
                       % re.sub(r"\{\{(.+?)\}\}", _ev, "Hello %s!" % name))
        else:
            # VULN: builds an absolute canonical URL from the Host header -> host injection
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "127.0.0.1")
            self._send(200, ('<html><head><link rel="canonical" href="https://%s/"></head>'
                             '<body>' % host) + '<a href="/search?q=hi">search</a> '
                            '<a href="/item?id=1">item</a> '
                            '<a href="/account?id=1001">account</a> '
                            '<a href="/download?file=readme.txt">download</a> '
                            '<a href="/ping?host=127.0.0.1">ping</a> '
                            '<a href="/greet?name=guest">greet</a> '
                            '<a href="/xmlrpc.php">xml-rpc</a> '
                            # business-logic surface for the Tier-2 lead miner (user_id link + checkout form)
                            '<a href="/account?user_id=1001">my account</a>'
                            '<form method="post" action="/checkout">'
                            '<input name="amount"><input name="coupon"></form>'
                            '</body></html>')

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if u.path == "/xmlrpc.php":
            # VULN: resolves an external SYSTEM entity by actually reading the file -> XXE
            m = re.search(r'<!ENTITY\s+\w+\s+SYSTEM\s+"file://([^"]+)"', body)
            out = "no entity"
            if m and "&xxe;" in body:
                path = m.group(1)
                if re.match(r"/[A-Za-z]:/", path):
                    path = path[1:]  # strip the leading slash before a Windows drive letter
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        out = fh.read(4096)
                except Exception:
                    out = "parse error"
            self._send(200, "<result>%s</result>" % out)
        elif u.path == "/forgot-password":
            # VULN: builds the password-reset link from the Host header -> reset poisoning
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "127.0.0.1")
            self._send(200, '<html><body>Reset link sent: '
                            '<a href="https://%s/reset?token=abc123">reset your password</a>'
                            '</body></html>' % host)
        else:
            self._send(404, "<html><body>not found</body></html>")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    print("vuln test app on http://127.0.0.1:%d" % port)
    HTTPServer(("127.0.0.1", port), H).serve_forever()
