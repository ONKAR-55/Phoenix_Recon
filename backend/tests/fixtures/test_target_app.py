"""Controlled local test web application matching SPEC.md §8.1 ground-truth rubric."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

# Minimal valid 1x1 PNG bytes
_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00"
    b"\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

# Minimal WOFF2 header bytes
_WOFF2_BYTES = b"wOF2\x00\x01\x00\x00\x00\x00\x00\x20\x00\x01\x00\x00\x00\x00\x00\x00"

_ORIGINAL_APP_SOURCE = """\
// Original client-side application source (recovered via source map)
const INTERNAL_DEBUG_KEY = "phx_test_debug_key_9911";

function renderSearchResults() {
  const container = document.getElementById("results");
  if (container) {
    container.innerHTML = new URLSearchParams(location.search).get("q");
  }
}

function loadAdminPanel() {
  if (window.currentUser && window.currentUser.role === "admin") {
    fetch("/api/admin/users");
  }
}

function submitCheckoutOrder() {
  return fetch("/api/orders/checkout", {
    method: "POST",
    body: JSON.stringify({ itemId: 1, unitPrice: 100, discountPercent: 0 }),
  });
}

function loadProfileAndProducts() {
  fetch("/api/products");
  fetch("/api/users/42/profile");
}

window.addEventListener("DOMContentLoaded", () => {
  renderSearchResults();
  loadProfileAndProducts();
  loadAdminPanel();
});
"""

_APP_MIN_JS = (
    'function initApp(){const e=document.getElementById("results");'
    'if(e){e.innerHTML=new URLSearchParams(location.search).get("q");}'
    'if(window.currentUser&&window.currentUser.role==="admin"){fetch("/api/admin/users");}'
    'fetch("/api/products");fetch("/api/users/42/profile");}'
    'window.addEventListener("DOMContentLoaded",initApp);\n'
    "//# sourceMappingURL=/static/js/app.min.js.map\n"
)

_APP_MAP_JSON = json.dumps(
    {
        "version": 3,
        "file": "app.min.js",
        "sources": ["webpack:///src/app.js"],
        "sourcesContent": [_ORIGINAL_APP_SOURCE],
        "names": [],
        "mappings": "AAAA",
    }
)

_VENDOR_MIN_JS = (
    "window.PhoenixVendor={version:'1.0.0'};\n"
    "//# sourceMappingURL=https://external-cdn.example/vendor.js.map\n"
)

_MISSING_MIN_JS = (
    "function missingMapHelper(){return true;}\n"
    "//# sourceMappingURL=/static/js/missing.js.map\n"
)

_INVALID_MIN_JS = (
    "function invalidMapHelper(){return 1;}\n"
    "//# sourceMappingURL=/static/js/invalid.js.map\n"
)

_CLEAN_JS = "export function formatLabel(s){return String(s||'').trim();}\n"

_APP_CSS = (
    "@font-face{font-family:'PhoenixMono';src:url('/static/fonts/mono.woff2') format('woff2');}"
    "body{font-family:'PhoenixMono',monospace;background:#111;color:#eee;margin:0;padding:16px;}"
    ".nav a{color:#6cf;margin-right:12px;}"
)

_PAGES: dict[str, tuple[str, str]] = {
    "/": (
        "Phoenix Test Target - Home",
        """<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Phoenix Test Target - Home</title>
  <link rel="stylesheet" href="/static/css/app.css" />
  <link rel="icon" href="/static/img/logo.png" />
</head>
<body>
  <nav class="nav">
    <a href="/login">Login</a>
    <a href="/dashboard">Dashboard</a>
    <a href="/products">Products</a>
    <a href="/admin">Admin</a>
    <a href="/redirect-external">External Redirect</a>
    <a href="https://external-blocked.example/secret">Out of Scope Link</a>
  </nav>
  <img src="/static/img/logo.png" alt="Logo" />
  <div id="results"></div>
  <script src="/static/js/app.min.js"></script>
  <script src="/static/js/vendor.min.js"></script>
  <script src="/static/js/missing.min.js"></script>
  <script src="/static/js/clean.js"></script>
</body>
</html>""",
    ),
    "/login": (
        "Login - Phoenix Test Target",
        """<!doctype html>
<html>
<head><title>Login - Phoenix Test Target</title><link rel="stylesheet" href="/static/css/app.css" /></head>
<body>
  <h1>Sign In</h1>
  <form method="post" action="/api/auth/login">
    <input name="username" type="text" />
    <input name="password" type="password" />
    <button type="submit">Login</button>
  </form>
</body>
</html>""",
    ),
    "/dashboard": (
        "Dashboard - Phoenix Test Target",
        """<!doctype html>
<html>
<head><title>Dashboard - Phoenix Test Target</title><link rel="stylesheet" href="/static/css/app.css" /></head>
<body>
  <h1>Dashboard</h1>
  <div id="results"></div>
  <script src="/static/js/app.min.js"></script>
</body>
</html>""",
    ),
    "/products": (
        "Products - Phoenix Test Target",
        """<!doctype html>
<html>
<head><title>Products - Phoenix Test Target</title><link rel="stylesheet" href="/static/css/app.css" /></head>
<body>
  <h1>Products</h1>
  <a href="/products?cat=security">Security Tools</a>
  <script src="/static/js/clean.js"></script>
</body>
</html>""",
    ),
    "/admin": (
        "Admin - Phoenix Test Target",
        """<!doctype html>
<html>
<head><title>Admin - Phoenix Test Target</title><link rel="stylesheet" href="/static/css/app.css" /></head>
<body><h1>Admin Console</h1></body>
</html>""",
    ),
    "/invalid-map-page": (
        "Invalid Map Test",
        """<!doctype html>
<html>
<head><title>Invalid Map Test</title></head>
<body><script src="/static/js/invalid.min.js"></script></body>
</html>""",
    ),
}


class _TargetRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Silence noisy stdout logging during pytest runs
        return

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path or "/"

        if path in _PAGES:
            _, html = _PAGES[path]
            self._send_bytes(200, html.encode("utf-8"), "text/html; charset=utf-8")
            return

        if path == "/static/css/app.css":
            self._send_bytes(200, _APP_CSS.encode("utf-8"), "text/css; charset=utf-8")
            return

        if path == "/static/img/logo.png":
            self._send_bytes(200, _PNG_BYTES, "image/png")
            return

        if path == "/static/fonts/mono.woff2":
            self._send_bytes(200, _WOFF2_BYTES, "font/woff2")
            return

        if path == "/static/js/app.min.js":
            self._send_bytes(200, _APP_MIN_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            return

        if path == "/static/js/app.min.js.map":
            self._send_bytes(200, _APP_MAP_JSON.encode("utf-8"), "application/json; charset=utf-8")
            return

        if path == "/static/js/vendor.min.js":
            self._send_bytes(200, _VENDOR_MIN_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            return

        if path == "/static/js/missing.min.js":
            self._send_bytes(200, _MISSING_MIN_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            return

        if path == "/static/js/invalid.min.js":
            self._send_bytes(200, _INVALID_MIN_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            return

        if path == "/static/js/invalid.js.map":
            self._send_bytes(200, b"{not valid json!!!", "application/json; charset=utf-8")
            return

        if path == "/static/js/clean.js":
            self._send_bytes(200, _CLEAN_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            return

        if path == "/redirect-external":
            self.send_response(302)
            self.send_header("Location", "https://external-blocked.example/outside")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if path == "/redirect-internal":
            self.send_response(302)
            self.send_header("Location", "/products")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if path == "/api/products":
            payload = json.dumps(
                {"products": [{"id": 1, "name": "Recon Pro", "price": 100}]}
            ).encode("utf-8")
            self._send_bytes(
                200,
                payload,
                "application/json; charset=utf-8",
                extra_headers={
                    "Set-Cookie": "session=SUPER_SECRET_COOKIE_VALUE_123; HttpOnly",
                    "X-Debug-Auth": "debug_secret_token_xyz",
                },
            )
            return

        if path == "/api/users/42/profile":
            payload = json.dumps({"id": 42, "username": "alice", "role": "user"}).encode("utf-8")
            self._send_bytes(200, payload, "application/json; charset=utf-8")
            return

        if path == "/api/admin/users":
            payload = json.dumps({"error": "unauthorized"}).encode("utf-8")
            self._send_bytes(401, payload, "application/json; charset=utf-8")
            return

        if path == "/api/debug/config":
            payload = json.dumps({"debug": True, "env": "staging"}).encode("utf-8")
            self._send_bytes(200, payload, "application/json; charset=utf-8")
            return

        if path == "/error-500":
            self._send_bytes(500, b"<h1>Internal Server Error</h1>", "text/html; charset=utf-8")
            return

        if path == "/slow":
            time.sleep(1.5)
            self._send_bytes(200, b"<html><body>Slow Page</body></html>", "text/html; charset=utf-8")
            return

        self._send_bytes(404, b"Not Found", "text/plain; charset=utf-8")


class ControlledTargetServer:
    """Thread-backed local HTTP server on 127.0.0.1:0 for deterministic live capture tests."""

    def __init__(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _TargetRequestHandler)
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "ControlledTargetServer":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                kwargs={"poll_interval": 0.1},
                daemon=True,
                name="phx-test-target",
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "ControlledTargetServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
