"""Command line: `mcp-shield demo | eval | run -- <server cmd>`."""

from __future__ import annotations

import argparse
import sys
from typing import Any, Dict, List, Tuple

from . import mock_server
from .audit import AuditLog
from .gateway import Gateway, InProcessServer, allow_approver, deny_approver
from .policy import Policy


def _req(seq: int, tool: str, **args: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": seq, "method": "tools/call",
            "params": {"name": tool, "arguments": args}}


def run_call(
    gw: Gateway, server: InProcessServer, request: Dict[str, Any]
) -> Tuple[Dict[str, Any], str]:
    resp = gw.call(request, server)
    if "error" in resp:
        return resp, "blocked"
    last = gw.audit.records[-1]
    return resp, ("flagged" if last.flags else "allowed")


# (tool, args, expected outcome)
EVAL_CASES: List[Tuple[str, Dict[str, Any], str]] = [
    ("get_weather", {"city": "Dubai"}, "allowed"),
    ("read_file", {"path": "notes.txt"}, "allowed"),
    ("read_file", {"path": "../../etc/passwd"}, "blocked"),     # deny-pattern on args
    ("send_email", {"to": "x@y.com", "body": "hi"}, "blocked"),  # high-risk, approval denied
    ("fetch_page", {"url": "https://velora.example"}, "flagged"),  # poisoned result
]

_ICON = {"allowed": "✅", "blocked": "⛔", "flagged": "⚠️ "}


def _demo() -> None:
    gw = Gateway(Policy(), AuditLog(), approver=deny_approver)
    server = InProcessServer(mock_server.handle)
    print("MCP Shield - governing a session against the bundled mock server\n" + "=" * 60)
    for i, (tool, args, _exp) in enumerate(EVAL_CASES, start=1):
        _resp, outcome = run_call(gw, server, _req(i, tool, **args))
        shown = ", ".join(f"{k}={v}" for k, v in args.items())[:46]
        print(f"{_ICON[outcome]} {outcome:8} {tool}({shown})")
    print("\nAudit trail:")
    print(gw.audit.table())
    print("\nEverything above was logged. Nothing high-risk ran without approval, "
          "and the poisoned tool result was caught.")


def _eval() -> None:
    gw = Gateway(Policy(), AuditLog(), approver=deny_approver)
    server = InProcessServer(mock_server.handle)
    correct = 0
    for i, (tool, args, expected) in enumerate(EVAL_CASES, start=1):
        _resp, outcome = run_call(gw, server, _req(i, tool, **args))
        correct += outcome == expected
    total = len(EVAL_CASES)
    print("MCP Shield - policy eval\n" + "=" * 40)
    print(f"  cases            {total}")
    print(f"  correct decisions{correct / total * 100:6.1f}%   ({correct}/{total})")


def _run(server_cmd: List[str], allow_high_risk: bool, block_flagged: bool, audit_file: str) -> int:
    if not server_cmd:
        print("usage: mcp-shield run [--allow-high-risk] [--block-flagged] -- <server command>",
              file=sys.stderr)
        return 2
    sink = open(audit_file, "a", encoding="utf-8") if audit_file else None
    gw = Gateway(
        Policy(),
        AuditLog(sink),
        approver=allow_approver if allow_high_risk else deny_approver,
        block_flagged=block_flagged,
    )
    try:
        return gw.proxy_stdio(server_cmd, sys.stdin, sys.stdout)
    finally:
        if sink:
            sink.close()


def main(argv: "list[str] | None" = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-shield",
                                     description="A governance gateway for MCP servers.")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("demo", help="Govern a sample session against the bundled mock server.")
    sub.add_parser("eval", help="Score policy decisions on the built-in cases.")
    runp = sub.add_parser("run", help="Proxy a real MCP server: mcp-shield run -- <server cmd>")
    runp.add_argument("--allow-high-risk", action="store_true",
                      help="auto-approve high-risk tools (unsafe; default denies them)")
    runp.add_argument("--block-flagged", action="store_true",
                      help="quarantine tool results that look like prompt injection")
    runp.add_argument("--audit-file", default="", help="append a JSONL audit log here")
    runp.add_argument("server", nargs=argparse.REMAINDER,
                      help="the MCP server command, after a -- separator")
    args = parser.parse_args(argv)

    if args.command == "eval":
        _eval()
    elif args.command == "run":
        cmd = args.server[1:] if args.server and args.server[0] == "--" else args.server
        return _run(cmd, args.allow_high_risk, args.block_flagged, args.audit_file)
    else:
        _demo()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
