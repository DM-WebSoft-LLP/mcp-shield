"""The policy engine: decide allow / deny / approve for each tool call."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .types import ALLOW, APPROVE, DENY, Decision

# Tools that change the world or move data are gated by default.
DEFAULT_HIGH_RISK = ["send_email", "delete_file", "write_file", "run_command", "transfer", "pay"]
DEFAULT_DENY_ARG_PATTERNS = [
    r"rm\s+-rf", r"\.\./\.\.", r"DROP\s+TABLE", r"\bsudo\b", r"/etc/passwd",
]


@dataclass
class Policy:
    allow: Optional[List[str]] = None            # if set, ONLY these tools may run
    deny: List[str] = field(default_factory=list)
    high_risk: List[str] = field(default_factory=lambda: list(DEFAULT_HIGH_RISK))
    deny_arg_patterns: List[str] = field(default_factory=lambda: list(DEFAULT_DENY_ARG_PATTERNS))
    rate_limit: Dict[str, int] = field(default_factory=dict)   # tool -> max calls per session
    scan_results: bool = True
    _counts: Dict[str, int] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Policy":
        known = {"allow", "deny", "high_risk", "deny_arg_patterns", "rate_limit", "scan_results"}
        return cls(**{k: v for k, v in data.items() if k in known})

    @classmethod
    def from_file(cls, path: str) -> "Policy":
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    def decide(self, tool: str, params: Any) -> Decision:
        if tool in self.deny:
            return Decision(DENY, tool, "tool is on the deny-list")
        if self.allow is not None and tool not in self.allow:
            return Decision(DENY, tool, "tool is not on the allow-list")

        blob = json.dumps(params, default=str)
        for pat in self.deny_arg_patterns:
            if re.search(pat, blob, re.IGNORECASE):
                return Decision(DENY, tool, f"argument matched deny pattern /{pat}/")

        limit = self.rate_limit.get(tool)
        if limit is not None:
            self._counts[tool] = self._counts.get(tool, 0) + 1
            if self._counts[tool] > limit:
                return Decision(DENY, tool, f"rate limit exceeded ({limit} per session)")

        if tool in self.high_risk:
            return Decision(APPROVE, tool, "high-risk tool requires approval")
        return Decision(ALLOW, tool, "")
