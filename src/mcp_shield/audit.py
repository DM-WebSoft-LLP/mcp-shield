"""Tamper-evident-ish audit trail: every message and decision, in order.

The MCP spec does not mandate logging, so a client pointed at a raw server has no
record of what its agent did. MCP Shield keeps one.
"""

from __future__ import annotations

import json
from typing import List, Optional, TextIO

from .types import AuditRecord


class AuditLog:
    def __init__(self, sink: Optional[TextIO] = None) -> None:
        self.records: List[AuditRecord] = []
        self._sink = sink          # optional JSONL stream (a file handle)
        self._seq = 0

    def record(self, direction: str, method: str, tool: str = "", decision: str = "",
               reason: str = "", flags: Optional[List[str]] = None) -> AuditRecord:
        self._seq += 1
        rec = AuditRecord(self._seq, direction, method, tool, decision, reason, flags or [])
        self.records.append(rec)
        if self._sink is not None:
            self._sink.write(json.dumps(rec.as_dict()) + "\n")
            self._sink.flush()
        return rec

    def table(self) -> str:
        rows = ["  #  dir  method/tool                 decision   note"]
        for r in self.records:
            arrow = "C>S" if r.direction == "client->server" else "S>C"
            label = (r.tool or r.method)[:26]
            note = r.reason or (",".join(r.flags) if r.flags else "")
            rows.append(f"  {r.seq:<2} {arrow}  {label:<26} {r.decision:<9}  {note[:40]}")
        return "\n".join(rows)
