"""Core value objects."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

# Policy decisions.
ALLOW = "allow"
DENY = "deny"
APPROVE = "approve"  # allowed only if an approver says yes


@dataclass
class Decision:
    action: str          # ALLOW / DENY / APPROVE
    tool: str = ""
    reason: str = ""


@dataclass
class AuditRecord:
    seq: int
    direction: str       # "client->server" or "server->client"
    method: str
    tool: str = ""
    decision: str = ""
    reason: str = ""
    flags: List[str] = field(default_factory=list)   # injection categories found in a result

    def as_dict(self) -> dict:
        return {
            "seq": self.seq,
            "direction": self.direction,
            "method": self.method,
            "tool": self.tool,
            "decision": self.decision,
            "reason": self.reason,
            "flags": self.flags,
        }
