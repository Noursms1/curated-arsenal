# -*- coding: utf-8 -*-
"""A local app with the five scenarios the first authenticated-crawl proof needs.

The proof is local on purpose. A crawl is the one part of this app that carries a real
login, and the first thing to establish is not that it reaches a page behind a sign-in but
that the rules hold when it does. So the app here is a fixture on loopback:

  * a successful login - the page answers 200 with the account's cookie and 401 without it;
  * an expired session - the cookie the fixture knows as expired answers 401;
  * an off-scope redirect - a 302 whose Location is another host, on loopback and still
    outside the scope this crawl was given;
  * a rate limit - a 429 with Retry-After;
  * a 403 - a page the account may not open, which is a response and not a stop.

Nothing here is a program, nothing leaves loopback, and the second app exists to prove it
was never asked: it counts every request it receives, and the number has to stay zero.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

VALID_SID = "sid-valid-8c41f0"
EXPIRED_SID = "sid-expired-2b7d19"

HOME = (
    "<html><head><title>Acme account home</title></head><body>"
    '<a href="/account">Account</a>'
    '<a href="/forbidden">Billing</a>'
    '<a href="/rate-limited">Reports</a>'
    '<a href="/redirect">Docs</a>'
    '<a href="/logout">Log out</a>'
    '<form action="/search" method="get"><input name="q"></form>'
    "</body></html>"
)
ACCOUNT = "<html><head><title>Signed in as the fixture account</title></head><body>ok</body></html>"
SIGN_IN = "<html><head><title>Sign in</title></head><body>sign in</body></html>"


def _cookie_sid(header: Optional[str]) -> Optional[str]:
    for part in str(header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name.strip().lower() == "sid":
            return value.strip()
    return None


class LocalApp:
    """One loopback app. `requests` is every request it received, in order."""

    def __init__(self, *, elsewhere_port: int = 0, name: str = "app"):
        self.name = name
        self.elsewhere_port = elsewhere_port
        self.requests: List[Dict[str, Any]] = []
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # noqa: D102 - a fixture writes no log
                return

            def _send(self, status: int, body: str = "", headers: Optional[Dict[str, str]] = None):
                payload = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            def _route(self):
                sid = _cookie_sid(self.headers.get("Cookie"))
                app.requests.append({"path": self.path, "method": self.command,
                                     "sid": sid, "headers": dict(self.headers)})
                path = self.path.split("?")[0]

                if path == "/landing":
                    return self._send(200, "<title>Elsewhere</title>")
                if sid is None:
                    return self._send(401, SIGN_IN)
                if sid == EXPIRED_SID:
                    return self._send(401, SIGN_IN)
                if sid != VALID_SID:
                    return self._send(401, SIGN_IN)
                if path == "/":
                    return self._send(200, HOME)
                if path == "/account":
                    return self._send(200, ACCOUNT)
                if path == "/forbidden":
                    return self._send(403, "<title>Not for this account</title>")
                if path == "/rate-limited":
                    return self._send(429, "<title>Slow down</title>", {"Retry-After": "60"})
                if path == "/redirect":
                    port = app.elsewhere_port
                    return self._send(302, "", {"Location": "http://localhost:%d/landing" % port})
                if path == "/sign-in":
                    return self._send(200, SIGN_IN)
                return self._send(404, "<title>Not found</title>")

            def do_GET(self):  # noqa: N802 - the handler's own spelling
                self._route()

            def do_HEAD(self):  # noqa: N802
                self._route()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> "LocalApp":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> "LocalApp":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- addresses ---------------------------------------------------------
    @property
    def host(self) -> str:
        return "127.0.0.1"

    def url(self, path: str = "/") -> str:
        return "http://127.0.0.1:%d%s" % (self.port, path)

    @property
    def paths(self) -> List[str]:
        return [row["path"] for row in self.requests]


class FixtureSite:
    """The app, plus the second app that stands for a host outside the scope."""

    def __init__(self):
        self.elsewhere = LocalApp(name="elsewhere").start()
        self.app = LocalApp(elsewhere_port=self.elsewhere.port).start()

    def stop(self) -> None:
        self.app.stop()
        self.elsewhere.stop()

    def __enter__(self) -> "FixtureSite":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
