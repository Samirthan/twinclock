"""The TwinClock app: a small web server that only this computer can reach.

Protections:
  * listens on 127.0.0.1 only, and checks the Host header (blocks DNS rebinding);
  * needs the access key from the start link, kept in an HttpOnly, SameSite=Strict cookie,
    so other web pages and other users of the computer cannot use it;
  * every change needs a custom header and, when sent, a matching Origin (blocks CSRF);
  * strict Content Security Policy, no caching, no framing;
  * size limits on every request, and uploaded ZIP files are unpacked safely.
"""
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
import traceback
import urllib.parse
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, llm, protect
from .demo import create_demo, fix_demo
from .html_report import POLICY as REPORT_POLICY
from .report import write_reports
from .risk import Assumptions
from .scanner import compare
from .sitecheck import check_site
from .uploads import safe_extract

STATIC = Path(__file__).resolve().parent / "static"
ASSETS = {"/app.css": ("app.css", "text/css"), "/app.js": ("app.js", "text/javascript")}
APP_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
              "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
DOWNLOADS = {"report.html": "text/html", "migration-plan.md": "text/markdown", "findings.csv": "text/csv",
             "report.json": "application/json", "report.sarif": "application/json",
             "cbom.cdx.json": "application/json"}
ID = re.compile(r"^[0-9]{14}-[0-9a-f]{12}$")
MAX_JSON = 20_000
MAX_UPLOAD = 30_000_000
KEEP_SCANS = 30

LOCKED = """<!doctype html><html lang="en"><meta charset="utf-8"><title>TwinClock</title>
<p style="font-family:sans-serif;max-width:32em;margin:3em auto">TwinClock is locked. Open it with the
full link printed in the terminal window (it ends with <code>?key=...</code>).</p></html>"""


class Refused(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class App:
    """State behind the web page. run_scan(path, assumptions, history, use_ai, say) returns a Result."""

    def __init__(self, run_scan, data_dir):
        self.run_scan = run_scan
        self.scans = Path(data_dir) / "scans"
        self.work = Path(tempfile.mkdtemp(prefix="twinclock-"))
        self.busy = threading.Lock()          # one scan at a time
        self.jobs = {}
        self.demo = None

    def close(self):
        shutil.rmtree(self.work, ignore_errors=True)

    # --- scans ------------------------------------------------------------

    def start(self, target, scan_function):
        """Run scan_function(say) in the background and return the job id."""
        if not self.busy.acquire(blocking=False):
            raise Refused(409, "A scan is already running. Wait for it to finish.")
        number = secrets.token_hex(8)
        job = {"state": "running", "log": [], "report": "", "error": ""}
        self.jobs[number] = job

        def say(message):
            job["log"] = (job["log"] + [str(message).strip().replace("[agent] ", "AI ")])[-200:]

        def worker():
            try:
                job["report"] = self.save(scan_function(say), target)
                job["state"] = "done"
            except (ValueError, OSError, llm.LLMError) as error:
                job["error"], job["state"] = str(error), "error"
            except Exception as error:      # show something instead of spinning forever
                traceback.print_exc()
                job["error"], job["state"] = f"Unexpected error: {type(error).__name__}", "error"
            finally:
                self.busy.release()

        threading.Thread(target=worker, daemon=True).start()
        return number

    def save(self, result, target) -> str:
        target_id = hashlib.sha256(target.encode("utf-8", "replace")).hexdigest()[:16]
        previous = next((s for s in self.history() if s.get("target") == target_id), None)
        if previous:
            try:
                compare(result, json.loads((self.scans / previous["id"] / "report.json").read_text(encoding="utf-8")))
            except (OSError, ValueError, KeyError):
                pass
        now = datetime.datetime.now()
        number = f"{now:%Y%m%d%H%M%S}-{secrets.token_hex(6)}"
        folder = self.scans / number
        write_reports(result, folder)
        live = [f for f in result.findings if f.live]
        meta = {"id": number, "target": target_id, "name": Path(result.root).name or "project",
                "when": f"{now:%Y-%m-%d %H:%M}", "grade": result.grade,
                "today": sum(1 for f in live if f.clock == "today"),
                "tomorrow": sum(1 for f in live if f.clock == "tomorrow")}
        (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        for old in self.history()[KEEP_SCANS:]:
            shutil.rmtree(self.scans / old["id"], ignore_errors=True)
        return number

    def history(self):
        entries = []
        for folder in sorted(self.scans.glob("*"), reverse=True) if self.scans.is_dir() else []:
            if not ID.match(folder.name):
                continue
            try:
                entries.append(json.loads((folder / "meta.json").read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        return entries

    def clear_history(self):
        for entry in self.history():
            shutil.rmtree(self.scans / entry["id"], ignore_errors=True)

    # --- actions ----------------------------------------------------------

    def status(self):
        client = llm.LLMClient.from_environment()
        today = datetime.date.today()
        return {"version": __version__, "ai": client is not None,
                "model": client.model if client else "",
                "ai_host": urllib.parse.urlsplit(client.url).hostname if client else "",
                "days_2030": max(0, (datetime.date(2030, 12, 31) - today).days),
                "days_2035": max(0, (datetime.date(2035, 12, 31) - today).days),
                "demo": self.demo is not None}

    @staticmethod
    def options(data):
        """Read scan options sent by the page."""
        def years(name, default):
            try:
                value = int(data.get(name) or default)
            except (ValueError, TypeError):
                raise Refused(400, "Years must be whole numbers.") from None
            if value != default and not 0 < value <= 100:
                raise Refused(400, "Use a number of years from 1 to 100.")
            return value

        return {"assumptions": Assumptions(years("data_years", 0), years("migration_years", 3),
                                           years("quantum_years", 10)),
                "history": bool(data.get("history", True)), "use_ai": bool(data.get("ai", False))}

    def scan_folder(self, data):
        path = str(data.get("path", "")).strip().strip('"').strip()
        if not path:
            raise Refused(400, "Type a folder path first, or choose a ZIP file.")
        if not Path(path).is_dir():
            raise Refused(400, f"Not a folder on this computer: {path}")
        options = self.options(data)
        return self.start("folder:" + str(Path(path).resolve()),
                          lambda say: self.run_scan(path, say=say, **options))

    def scan_demo(self, data):
        options = self.options(data)
        if data.get("action") == "fix":
            if self.demo is None:
                raise Refused(400, "Scan the demo project first.")
            root = self.demo
        else:
            root = self.work / f"demo-{secrets.token_hex(4)}" / "demo-clinic"

        def run(say):
            if data.get("action") == "fix":
                say("Repairing the demo project")
                fix_demo(root)
            else:
                say("Creating a fake clinic project with fake secrets")
                create_demo(root)
                self.demo = root
            return self.run_scan(str(root), say=say, **options)

        return self.start("demo:" + str(root), run)

    def scan_upload(self, archive, name, options):
        stem = re.sub(r"[^A-Za-z0-9._ -]", "_", Path(name.replace("\\", "/")).name)[:60]
        stem = (stem[:-4] if stem.lower().endswith(".zip") else stem).strip(" .") or "upload"
        folder = self.work / f"upload-{secrets.token_hex(4)}"

        def run(say):
            try:
                say("Unpacking the ZIP safely")
                root, unsafe = safe_extract(archive, folder / stem)
                result = self.run_scan(str(root), say=say, **dict(options, history=False))
                result.root = str(folder / stem)
                result.notes.append("Git history is only checked for folders on this computer, not for ZIP files.")
                if unsafe:
                    result.notes.append(f"{unsafe} unsafe entries in the ZIP (for example paths that try to "
                                        "leave the folder) were refused.")
                return result
            finally:
                shutil.rmtree(folder, ignore_errors=True)
                Path(archive).unlink(missing_ok=True)

        try:
            return self.start("zip:" + stem, run)
        except Refused:
            Path(archive).unlink(missing_ok=True)
            raise


def make_server(port, app):
    token = secrets.token_urlsafe(24)

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "TwinClock", ""
        timeout = 60

        def log_message(self, *args):
            pass

        def _send(self, status, body, kind="application/json", policy="default-src 'none'", extra=()):
            data = body if isinstance(body, bytes) else body.encode("utf-8", "replace")
            self.send_response(status)
            headers = [("Content-Type", f"{kind}; charset=utf-8"), ("Content-Length", str(len(data))),
                       ("Content-Security-Policy", policy), ("X-Content-Type-Options", "nosniff"),
                       ("X-Frame-Options", "DENY"), ("Cache-Control", "no-store"),
                       ("Referrer-Policy", "no-referrer"), ("Cross-Origin-Resource-Policy", "same-origin"),
                       ("Cross-Origin-Opener-Policy", "same-origin"), *extra]
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, data, status=200):
            self._send(status, json.dumps(data))

        def _port(self):
            return self.server.server_address[1]

        def _host_ok(self):
            return self.headers.get("Host") in (f"127.0.0.1:{self._port()}", f"localhost:{self._port()}")

        def _unlocked(self):
            try:
                cookie = SimpleCookie(self.headers.get("Cookie", ""))
            except CookieError:
                return False
            item = cookie.get(f"tc{self._port()}")
            return item is not None and hmac.compare_digest(item.value.encode(), token.encode())

        def do_GET(self):
            if not self._host_ok():
                return self._json({"error": "Forbidden"}, 403)
            url = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(url.query)
            key = query.get("key", [""])[0]
            if url.path == "/" and key:
                if not hmac.compare_digest(key.encode(), token.encode()):
                    return self._send(403, LOCKED, "text/html", "default-src 'none'; style-src 'unsafe-inline'")
                cookie = f"tc{self._port()}={token}; Path=/; HttpOnly; SameSite=Strict"
                return self._send(303, "", "text/plain", extra=[("Set-Cookie", cookie), ("Location", "/")])
            if not self._unlocked():
                return self._send(403, LOCKED, "text/html", "default-src 'none'; style-src 'unsafe-inline'")

            if url.path == "/":
                return self._send(200, (STATIC / "app.html").read_bytes(), "text/html", APP_POLICY)
            if url.path in ASSETS:
                name, kind = ASSETS[url.path]
                return self._send(200, (STATIC / name).read_bytes(), kind)
            if url.path == "/api/status":
                return self._json(app.status())
            if url.path == "/api/history":
                return self._json([{k: v for k, v in e.items() if k != "target"} for e in app.history()])
            if url.path == "/api/job":
                job = app.jobs.get(query.get("id", [""])[0])
                return self._json(job) if job else self._json({"error": "Unknown job"}, 404)
            parts = url.path.split("/")[1:]
            if parts[0] == "report" and len(parts) in (2, 3) and ID.match(parts[1]):
                return self._report(parts[1], parts[2] if len(parts) == 3 else "")
            return self._json({"error": "Not found"}, 404)

        def _report(self, number, name):
            folder = app.scans / number
            if name and name not in DOWNLOADS or not (folder / (name or "report.html")).is_file():
                return self._json({"error": "Not found"}, 404)
            data = (folder / (name or "report.html")).read_bytes()
            if name:
                disposition = ("Content-Disposition", f'attachment; filename="twinclock-{name}"')
                return self._send(200, data, DOWNLOADS[name], extra=[disposition])
            links = "".join(f'<a class="button" href="/report/{number}/{file}">{label}</a>' for file, label in (
                ("report.html", "Report"), ("migration-plan.md", "Migration plan"), ("findings.csv", "Spreadsheet"),
                ("report.sarif", "SARIF"), ("cbom.cdx.json", "Crypto inventory (CBOM)"), ("report.json", "JSON")))
            toolbar = (f'<nav class="toolbar"><a class="button" href="/">Back to TwinClock</a>'
                       f'<span class="mute">Download:</span>{links}</nav>')
            page = data.decode("utf-8", "replace").replace("<body><main>", "<body><main>" + toolbar, 1)
            return self._send(200, page, "text/html", REPORT_POLICY + "; frame-ancestors 'none'")

        def _body_length(self, limit):
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                raise Refused(411, "The request has no length.") from None
            if not 0 <= length <= limit:
                raise Refused(413, f"Too large. The limit is {limit // 1_000_000} MB." if limit > 10**6
                              else "Too large.")
            return length

        def do_POST(self):
            origin = self.headers.get("Origin")
            if (not self._host_ok() or not self._unlocked() or self.headers.get("X-TwinClock") != "1"
                    or (origin and origin != f"http://{self.headers.get('Host')}")):
                return self._json({"error": "Forbidden"}, 403)
            try:
                url = urllib.parse.urlsplit(self.path)
                if url.path == "/api/upload":
                    return self._upload(urllib.parse.parse_qs(url.query))
                raw = self.rfile.read(self._body_length(MAX_JSON))
                try:
                    data = json.loads(raw or b"{}")
                except ValueError:
                    raise Refused(400, "The request was not valid JSON.") from None
                if not isinstance(data, dict):
                    raise Refused(400, "The request was not valid.")
                return self._json(self._action(url.path, data))
            except Refused as error:
                self._json({"error": str(error)}, error.status)
            except (ValueError, OSError, llm.LLMError) as error:
                self._json({"error": str(error)}, 400)

        def _action(self, path, data):
            if path == "/api/scan":
                return {"job": app.scan_folder(data)}
            if path == "/api/demo":
                return {"job": app.scan_demo(data)}
            if path == "/api/site":
                return check_site(str(data.get("target", "")))
            if path == "/api/history/clear":
                app.clear_history()
                return {"ok": True}
            if path == "/api/key":
                llm.save_key(str(data.get("key", "")))
                return {"message": "The key is saved on this computer in the .env file."}
            if path == "/api/key/remove":
                llm.remove_key()
                return {"message": "The key was removed."}
            if path == "/api/key/test":
                return {"message": llm.test_connection()}
            if path == "/api/protect":
                folder = str(data.get("path", "")).strip().strip('"')
                if not folder:
                    raise Refused(400, "Type the folder path of your git project first.")
                if data.get("enable"):
                    protect.install(folder)
                    return {"message": "Commit guard is on. A commit that adds a secret is now blocked."}
                return {"message": "Commit guard is off." if protect.remove(folder) else "It was not on."}
            raise Refused(404, "Not found")

        def _upload(self, query):
            length = self._body_length(MAX_UPLOAD)
            archive = app.work / f"{secrets.token_hex(8)}.zip"
            with archive.open("wb") as target:
                remaining = length
                while remaining:
                    piece = self.rfile.read(min(remaining, 65536))
                    if not piece:
                        break
                    target.write(piece)
                    remaining -= len(piece)
            options = app.options({k: v[0] for k, v in query.items() if k != "ai"})
            options["use_ai"] = query.get("ai", [""])[0] == "1"
            self._json({"job": app.scan_upload(archive, query.get("name", ["upload.zip"])[0], options)})

    class Server(ThreadingHTTPServer):
        allow_reuse_address = os.name != "nt"    # on Windows "reuse" would let two programs share a port

    server = Server(("127.0.0.1", port), Handler)
    server.token = token
    return server
