"""Command line interface."""
import argparse
import json
import sys
import urllib.parse
import webbrowser
from pathlib import Path

from . import __version__
from .agent import Agent
from .demo import create_demo, fix_demo
from .llm import LLMClient, LLMError
from .models import SEVERITY_ORDER
from .report import write_reports
from .risk import Assumptions
from .scanner import compare, plain_summary, scan
from .web import make_server


def run_scan(path, assumptions=None, history=True, exclude=(), client=None, say=lambda message: None):
    result = scan(path, assumptions, history, exclude)
    if client:
        host = urllib.parse.urlsplit(client.url).hostname
        say(f"AI review with {client.model}. Code snippets with secrets hidden are sent to {host}.")
        Agent(client, result, say).run()
    return result


def _positive(text):
    value = int(text)
    if not 0 < value <= 100:
        raise argparse.ArgumentTypeError("use a number from 1 to 100")
    return value


def build_parser():
    parser = argparse.ArgumentParser(prog="twinclock",
                                     description="Find secrets abused today and encryption broken tomorrow.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    s = commands.add_parser("scan", help="scan a folder")
    s.add_argument("path")
    s.add_argument("--out", default="twinclock-report", help="report folder")
    s.add_argument("--no-ai", action="store_true", help="rule engine only; nothing leaves this computer")
    s.add_argument("--no-history", action="store_true", help="do not search git history")
    s.add_argument("--exclude", action="append", default=[], metavar="PATTERN", help="for example 'docs/*'")
    s.add_argument("--data-years", type=_positive, default=0, help="how long your data must stay secret")
    s.add_argument("--migration-years", type=_positive, default=3)
    s.add_argument("--quantum-years", type=_positive, default=10, help="assumed years until a quantum computer")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit code 1, for CI")
    s.add_argument("--baseline", help="an earlier report.json, to show what was fixed")
    s.add_argument("--open", action="store_true", help="open the report in the browser")

    d = commands.add_parser("demo", help="create an unsafe sample project with fake secrets")
    d.add_argument("path", nargs="?", default="demo-project")
    d.add_argument("--fix", action="store_true", help="repair an existing demo project")

    w = commands.add_parser("serve", help="open the local web page")
    w.add_argument("--port", type=int, default=8765)

    commands.add_parser("check-ai", help="test the AI connection")
    return parser


def cmd_scan(args):
    assumptions = Assumptions(args.data_years, args.migration_years, args.quantum_years)
    client = None if args.no_ai else LLMClient.from_environment()
    previous = json.loads(Path(args.baseline).read_text(encoding="utf-8")) if args.baseline else None
    if not args.no_ai and client is None:
        print("No AI key found, so only the rule engine runs. See README.md, 'Turn on the AI agent'.")
    result = run_scan(args.path, assumptions, not args.no_history, args.exclude, client, print)
    if previous is not None:
        compare(result, previous)
    report = write_reports(result, args.out)

    print(f"\nTwinClock grade: {result.grade}   ({result.stats['files']} files, {result.stats['seconds']}s)")
    print(plain_summary(result) if not result.agent_log else result.summary)
    print(result.ai_status)
    for f in [f for f in result.findings if f.category != "ready"][:25]:
        verdict = f" [{f.verdict}]" if f.verdict else ""
        print(f"  {f.id} {f.severity.upper():8} {f.path}:{f.line}  {f.title}{verdict}")
    hidden = sum(1 for f in result.findings if f.category != "ready") - 25
    if hidden > 0:
        print(f"  ... and {hidden} more in the report")
    if result.comparison:
        c = result.comparison
        print(f"Since last scan: {c['fixed']} fixed, {c['remaining']} remaining, {c['new']} new.")
    print(f"\nReport: {report.resolve()}")
    if args.open:
        webbrowser.open(report.resolve().as_uri())

    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= limit and f.verdict != "likely-false-positive"
               and f.category != "ready" for f in result.findings):
            return 1
    return 0


def cmd_serve(args):
    client = LLMClient.from_environment()

    def scan_for_web(path, use_ai, history):
        return run_scan(path, history=history, client=client if use_ai else None, say=print)

    server = make_server(args.port, scan_for_web, client is not None)
    address = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"TwinClock is running at {address}  (press Ctrl+C to stop)")
    webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


def cmd_check_ai():
    client = LLMClient.from_environment()
    if client is None:
        print("No AI key found. Put GEMINI_API_KEY=your_key in the .env file next to README.md.")
        return 2
    reply = client.chat([{"role": "user", "content": "Reply with the single word OK."}])
    print(f"AI connection works. Model {client.model} replied: {str(reply.get('content'))[:60]!r}")
    return 0


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):   # Windows consoles cannot print every character
        sys.stdout.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "serve":
            return cmd_serve(args)
        if args.command == "check-ai":
            return cmd_check_ai()
        path = fix_demo(args.path) if args.fix else create_demo(args.path)
        print(f"{'Repaired' if args.fix else 'Created'} demo project: {path}")
        return 0
    except (ValueError, OSError, LLMError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
