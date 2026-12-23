#!/usr/bin/env python3
"""
oob.py — catch-all out-of-band listener for local/VPN engagements.

Serves files from a web root AND logs every request (method, path, query,
headers, and POST body) to both the console and a log file. Use it to host
payloads (xss.js, cookie_snatcher.js, reverse shells) and to catch callbacks.

Embed a unique token in each payload's URL/path (see plm.py) and correlate
callbacks with:  python3 plm.py find --log oob.log

Usage:
    python3 oob.py [-p PORT] [-d WEBROOT] [-l LOGFILE]
    python3 oob.py            # port 8000, cwd as webroot, ./oob.log

This is for authorised testing only (CTF/lab/engagement you have scope for).
"""
import argparse
import datetime
import sys
from http.server import HTTPServer, SimpleHTTPRequestHandler
from functools import partial


def make_handler(logfile):
    class Handler(SimpleHTTPRequestHandler):
        # silence the default noisy logger; we do our own
        def log_message(self, *a):
            pass

        def _record(self, method):
            n = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(n).decode("latin1") if n else ""
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            hdrs = "; ".join(f"{k}: {v}" for k, v in self.headers.items())
            line = (f"[{ts}] {self.client_address[0]} {method} {self.path}\n"
                    f"         headers: {hdrs}\n"
                    f"         body: {body}\n")
            sys.stdout.write(line)
            sys.stdout.flush()
            with open(logfile, "a", encoding="utf-8") as fh:
                fh.write(line)
            return body

        def do_GET(self):
            self._record("GET")
            super().do_GET()

        def do_POST(self):
            self._record("POST")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok\n")

        def do_PUT(self):
            self._record("PUT")
            self.send_response(200)
            self.end_headers()

    return Handler


def main():
    ap = argparse.ArgumentParser(description="catch-all OOB listener + payload host")
    ap.add_argument("-p", "--port", type=int, default=8000)
    ap.add_argument("-d", "--dir", default=".", help="web root to serve (default: cwd)")
    ap.add_argument("-l", "--log", default="oob.log", help="log file (default: oob.log)")
    args = ap.parse_args()

    handler = partial(make_handler(args.log), directory=args.dir)
    srv = HTTPServer(("0.0.0.0", args.port), handler)
    print(f"[+] OOB listener on 0.0.0.0:{args.port}  webroot={args.dir}  log={args.log}")
    print("[+] Ctrl-C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] stopped")


if __name__ == "__main__":
    main()
