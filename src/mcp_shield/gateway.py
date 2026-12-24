"""The gateway: sit between an MCP client and an MCP server, govern every call.

Two ways to drive it:
  * in-process  -> Gateway.call(request) returns the (possibly blocked) response.
    Used by the demo, the eval, and your tests.
  * real stdio  -> Gateway.proxy_stdio(...) relays a live client <-> server session,
    applying the same decisions. Used by `mcp-shield run -- <server cmd>`.
"""

from __future__ import annotations

import json
import subprocess
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from .audit import AuditLog
from .policy import Policy
from .scan import scan_result
from .types import ALLOW, APPROVE, DENY

Approver = Callable[[Any], bool]


def deny_approver(_decision: Any) -> bool:
    return False


def allow_approver(_decision: Any) -> bool:
    return True


def _error(msg_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


class Gateway:
    def __init__(self, policy: Optional[Policy] = None, audit: Optional[AuditLog] = None,
                 approver: Approver = deny_approver, block_flagged: bool = False) -> None:
        self.policy = policy or Policy()
        self.audit = audit or AuditLog()
        self.approver = approver
        self.block_flagged = block_flagged
        self._pending: Dict[Any, str] = {}      # request id -> tool name awaiting a result
        self._lock = threading.Lock()

    # -- client -> server -------------------------------------------------

    def inspect_client(self, msg: Dict[str, Any]) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Return (forward?, block_response). If forward is False, send block_response
        back to the client instead of forwarding to the server."""
        method = msg.get("method", "")
        if method != "tools/call":
            self.audit.record("client->server", method or "response")
            return True, None

        params = msg.get("params", {}) or {}
        tool = params.get("name", "")
        decision = self.policy.decide(tool, params.get("arguments", {}))

        if decision.action == APPROVE:
            approved = self.approver(decision)
            decision.action = ALLOW if approved else DENY
            decision.reason = ("approved: " if approved else "approval denied: ") + decision.reason

        self.audit.record("client->server", method, tool, decision.action, decision.reason)
        if decision.action == DENY:
            reason = f"MCP Shield blocked '{tool}': {decision.reason}"
            return False, _error(msg.get("id"), -32001, reason)

        if "id" in msg:
            with self._lock:
                self._pending[msg["id"]] = tool
        return True, None

    # -- server -> client -------------------------------------------------

    def inspect_server(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        msg_id = msg.get("id")
        with self._lock:
            tool = self._pending.pop(msg_id, "") if msg_id is not None else ""
        if not tool or "result" not in msg:
            return msg

        flags = scan_result(msg["result"]) if self.policy.scan_results else []
        self.audit.record("server->client", "tools/call", tool,
                          "flagged" if flags else "clean", "", flags)
        if flags and self.block_flagged:
            return _error(msg_id, -32002,
                          f"MCP Shield quarantined the result of '{tool}': {', '.join(flags)}")
        return msg

    # -- in-process request/response (demo, eval, tests) ------------------

    def call(self, request: Dict[str, Any], server: "InProcessServer") -> Dict[str, Any]:
        forward, blocked = self.inspect_client(request)
        if not forward:
            return blocked
        response = server.request(request)
        return self.inspect_server(response)

    # -- real bidirectional stdio proxy -----------------------------------

    def proxy_stdio(self, server_cmd: List[str], client_in, client_out) -> int:
        proc = subprocess.Popen(
            server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, bufsize=1,
        )

        def pump_server_to_client() -> None:
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                out = self.inspect_server(msg)
                client_out.write(json.dumps(out) + "\n")
                client_out.flush()

        t = threading.Thread(target=pump_server_to_client, daemon=True)
        t.start()

        for line in client_in:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            forward, blocked = self.inspect_client(msg)
            if not forward:
                client_out.write(json.dumps(blocked) + "\n")
                client_out.flush()
                continue
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()

        proc.stdin.close()
        return proc.wait()


class InProcessServer:
    """Wraps a plain Python handler as an MCP-style server for the demo and tests."""

    def __init__(self, handler: Callable[[str, Dict[str, Any]], Any]) -> None:
        self.handler = handler

    def request(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        try:
            result = self.handler(msg.get("method", ""), msg.get("params", {}) or {})
            return {"jsonrpc": "2.0", "id": msg.get("id"), "result": result}
        except Exception as exc:
            return _error(msg.get("id"), -32000, str(exc))
