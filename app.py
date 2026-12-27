#!/usr/bin/env python3
"""Overshare Guard: finds Box files shared too openly. Python standard library only."""
import argparse
import http.cookies
import json
import os
import secrets
import sys
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from guard.agent import Guard
from guard.box import BoxClient, FakeBox

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")


def gateway():
    url = os.environ.get("BOX_GATEWAY")
    path = os.path.join(DATA, "gateway")
    if not url and os.path.exists(path):
        with open(path) as f:
            url = f.read().strip()
    if not url:
        sys.exit("Set BOX_GATEWAY to your Box connector address (Fly dashboard > Sandboxes > Connectors > Box).")
    return url


def real_guard():
    return Guard(BoxClient(gateway()), DATA)


class Demo:
    """A separate made-up Box account per visitor, in memory only. Never contacts Box or Claude."""

    def __init__(self, cap=300):
        self.sessions, self.cap, self.lock = OrderedDict(), cap, threading.Lock()

    def get(self, sid):
        with self.lock:
            if sid not in self.sessions:
                sid = secrets.token_urlsafe(16)
                self.sessions[sid] = Guard(FakeBox(), use_claude=False)
                while len(self.sessions) > self.cap:
                    self.sessions.popitem(last=False)
            self.sessions.move_to_end(sid)
            return sid, self.sessions[sid]


def make_handler(guard=None, demo=None):
    with open(os.path.join(HERE, "web", "index.html"), "rb") as f:
        page = f.read()

    class Handler(BaseHTTPRequestHandler):
        timeout = 30

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="application/json", cookie=None):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
            if cookie:
                self.send_header("Set-Cookie", f"sid={cookie}; Path=/; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(body)

        def who(self):
            if guard:
                return None, guard
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            return demo.get(c["sid"].value if "sid" in c else None)

        def do_GET(self):
            if self.path == "/":
                self.send(200, page, "text/html; charset=utf-8")
            elif self.path == "/api/state":
                sid, g = self.who()
                self.send(200, {**g.view(), "demo": bool(demo)}, cookie=sid)
            else:
                self.send(404, {"error": "Not found"})

        def do_POST(self):
            # Other websites cannot set this header, so they cannot press buttons here.
            if self.headers.get("X-Overshare-Guard") != "1":
                return self.send(403, {"error": "Missing header"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if not 0 <= n <= 4096:
                    raise ValueError("Request too large")
                key = json.loads(self.rfile.read(n) or b"{}").get("key", "")
                sid, g = self.who()
                action = self.path.removeprefix("/api/")
                if action in ("scan", "explain"):
                    out = getattr(g, action)()
                elif action in ("confirm", "verify", "false_alarm"):
                    out = getattr(g, action)(key)
                elif action == "simulate" and demo:
                    for e in g._finding(key)["exposures"]:
                        g.box.simulate_person_removing_link(e["kind"], e["id"])
                    out = g.view()
                else:
                    return self.send(404, {"error": "Not found"})
                self.send(200, {**out, "demo": bool(demo)}, cookie=sid)
            except (KeyError, ValueError, AttributeError) as e:
                self.send(400, {"error": str(e.args[0]) if e.args else "Bad request"})

    return Handler


def print_view(v):
    s = v["scan"]
    if not s:
        return print("No scan yet. Run: python3 app.py scan")
    print(f"\n{s['files']} files scanned, {s['flagged']} flagged, {v['numbers']['fixed']} fixed after "
          f"confirmation, {v['numbers']['false_alarms']} false alarms, {s['seconds']}s\n")
    for e in s["errors"]:
        print("  ! NOT CHECKED:", e)
    for f in v["findings"]:
        print(f"  [{f['level'].upper()}] {f['name']}   ({f['key']}, {f['status']['state']})")
        print("     ", f["explanation"])
        if f["status"].get("message"):
            print("     ", f["status"]["message"])
        for e in f["exposures"]:
            print("      open in Box:", e["url"])
    if not v["findings"] and s["complete"]:
        print("  No red flags found. That is not a promise that everything is fine.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    for c in ("scan", "status", "log"):
        sub.add_parser(c)
    for c in ("confirm", "verify", "false-alarm"):
        sub.add_parser(c).add_argument("key", help="for example file-123")
    s = sub.add_parser("serve")
    s.add_argument("--demo", action="store_true", help="made-up data, never contacts Box")
    s.add_argument("--port", type=int, default=8080)
    a = p.parse_args()

    if a.cmd == "serve":
        h = make_handler(demo=Demo()) if a.demo else make_handler(guard=real_guard())
        print(f"Overshare Guard {'DEMO ' if a.demo else ''}on port {a.port}", flush=True)
        return ThreadingHTTPServer(("0.0.0.0", a.port), h).serve_forever()
    g = real_guard()
    try:
        if a.cmd == "scan":
            g.scan()
            v = g.explain()
            print_view(v)
            if v["note"]:
                print("\n ", v["note"])
        elif a.cmd == "status":
            print_view(g.view())
        elif a.cmd == "log":
            for row in g.actions:
                print(json.dumps(row))
        else:
            print_view(getattr(g, a.cmd.replace("-", "_"))(a.key))
    except (KeyError, ValueError) as e:
        sys.exit(str(e.args[0]))


if __name__ == "__main__":
    main()
