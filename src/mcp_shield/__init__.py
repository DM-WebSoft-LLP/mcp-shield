"""MCP Shield - a governance gateway for MCP servers.

Audit every tool call, enforce an allow-list, gate high-risk tools behind
approval, and scan tool results for prompt injection. Zero-key, zero-dependency.
"""

from __future__ import annotations

from .audit import AuditLog
from .gateway import Gateway, InProcessServer, allow_approver, deny_approver
from .policy import Policy
from .scan import scan_result, scan_text
from .types import ALLOW, APPROVE, DENY, AuditRecord, Decision

__version__ = "0.2.0"

__all__ = [
    "ALLOW",
    "APPROVE",
    "DENY",
    "AuditLog",
    "AuditRecord",
    "Decision",
    "Gateway",
    "InProcessServer",
    "Policy",
    "__version__",
    "allow_approver",
    "deny_approver",
    "scan_result",
    "scan_text",
]
