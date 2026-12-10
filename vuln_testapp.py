#!/usr/bin/env python3
"""Deliberately vulnerable localhost app -- the DAST regression fixture (authorized: own app).
Used by `scan.py --live-test` to prove the scanner actually catches bugs.
  /search?q=   reflected XSS (raw echo into HTML)
  /item?id=    error-based SQLi (string-concat into a sqlite query)
Run standalone: python vuln_testapp.py 8899
"""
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
        else:
            self._send(200, '<html><body><a href="/search?q=hi">search</a> '
                            '<a href="/item?id=1">item</a></body></html>')


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    print("vuln test app on http://127.0.0.1:%d" % port)
    HTTPServer(("127.0.0.1", port), H).serve_forever()
