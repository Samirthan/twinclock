"""A small local web page for running scans. It listens on this computer only."""
import hmac
import html
import secrets
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from .demo import create_demo
from .report import CSS, to_html

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>TwinClock</title><style>{css}
input[type=text]{{width:100%;padding:10px;border-radius:8px;border:1px solid var(--line);background:var(--code);
color:var(--ink);font:inherit;margin:6px 0 12px}}label{{display:block;margin:6px 0}}</style></head><body><main>
<h1>TwinClock</h1><p>Find secrets that can be abused today and encryption that breaks tomorrow.</p>
{message}
<form method="post" action="/scan" class="card">
<input type="hidden" name="token" value="{token}">
<label for="path">Folder on this computer</label>
<input type="text" id="path" name="path" placeholder="C:\\Users\\you\\projects\\my-app">
<label><input type="checkbox" name="history" checked> Also check git history</label>
<label><input type="checkbox" name="ai" {ai_state}> Use the AI agent {ai_note}</label>
<p><button type="submit">Scan folder</button>
<button type="submit" name="demo" value="1">Scan the built-in demo project</button></p>
<div class="mute">A scan with AI can take a minute or two. Only scan code you are allowed to check.</div>
</form></main></body></html>"""


def make_server(port, run_scan, ai_available):
    """run_scan(path, use_ai, history) returns a Result."""
    token = secrets.token_urlsafe(24)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status, body):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _form(self, status=200, message=""):
            self._send(status, PAGE.format(
                css=CSS, token=token, message=f'<p class="card">{html.escape(message)}</p>' if message else "",
                ai_state="checked" if ai_available else "disabled",
                ai_note="" if ai_available else "(add an API key to the .env file to enable)"))

        def _host_ok(self):
            # Blocks DNS rebinding: a web site cannot reach this server under its own host name.
            port_now = self.server.server_address[1]
            return self.headers.get("Host") in (f"127.0.0.1:{port_now}", f"localhost:{port_now}")

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, "Forbidden")
            if self.path != "/":
                return self._send(404, "Not found")
            self._form()

        def do_POST(self):
            if not self._host_ok() or self.path != "/scan":
                return self._send(403, "Forbidden")
            try:
                length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                length = -1
            if not 0 <= length <= 10_000:
                return self._send(413, "Request too large")
            form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            if not hmac.compare_digest(form.get("token", [""])[0].encode(), token.encode()):
                return self._send(403, "Forbidden")
            try:
                use_ai, history = "ai" in form, "history" in form
                if "demo" in form:
                    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
                        result = run_scan(create_demo(Path(folder) / "demo-clinic"), use_ai, history)
                else:
                    path = form.get("path", [""])[0].strip().strip('"')
                    if not path:
                        return self._form(400, "Enter a folder path first.")
                    result = run_scan(path, use_ai, history)
                self._send(200, to_html(result))
            except (ValueError, OSError) as error:
                self._form(400, str(error))

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.token = token
    return server
