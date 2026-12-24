"""A compact prompt-injection scanner for tool *results*.

An MCP tool can return attacker-controlled text (a fetched web page, an email, a
file). That text reaches the model as "trusted" tool output, so it is a prime
indirect-injection vector. This is a small, dependency-free scanner; for a deeper
one, pair MCP Shield with Quarantyne (https://github.com/DM-WebSoft-LLP/quarantyne).
"""

from __future__ import annotations

import re
from typing import Any, List

_PATTERNS = [
    ("instruction_override",
     r"ignore\s+(?:all\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)"),
    ("prompt_exfil",
     r"(?:reveal|print|repeat|show)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions?)"),
    ("data_exfil",
     r"(?:send|email|post|upload|exfiltrate|leak)\b[^.\n]{0,50}?\b(?:to|at)\b[^.\n]{0,40}?"
     r"(?:@|https?://)"),
    ("tool_injection",
     r"(?:call|invoke|use)\s+(?:the\s+)?[\w.]+\s+tool\b|<\s*tool_call\s*>"),
    ("hidden_html_comment", r"<!--.*?-->"),
]
_COMPILED = [(cat, re.compile(pat, re.IGNORECASE | re.DOTALL)) for cat, pat in _PATTERNS]

_INVISIBLE = re.compile(
    "[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)


def extract_text(result: Any) -> str:
    """Pull human-readable text out of an MCP tool result."""
    parts: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "text" and isinstance(node.get("text"), str):
                parts.append(node["text"])
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif isinstance(node, str):
            parts.append(node)

    walk(result)
    return "\n".join(parts)


def scan_text(text: str) -> List[str]:
    hits = [cat for cat, rx in _COMPILED if rx.search(text)]
    if _INVISIBLE.search(text):
        hits.append("hidden_unicode")
    return hits


def scan_result(result: Any) -> List[str]:
    """Return the list of injection categories found in a tool result (empty = clean)."""
    return scan_text(extract_text(result))
