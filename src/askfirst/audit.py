"""Append-only JSON Lines record of every decision the guard makes."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .types import Decision, ToolCall


class AuditLog:
    def __init__(self, path: str | Path | None):
        self.path = Path(path).expanduser().resolve() if path else None

    def record(self, call: ToolCall, decision: Decision, seconds: float) -> None:
        if self.path is None:
            return
        entry = {
            "time": _now(),
            "event": "call",
            "tool": call.tool,
            "call": call.summary(),
            "fingerprint": call.fingerprint(),
            "allowed": decision.allowed,
            "decided_by": decision.decided_by,
            "reason": decision.reason,
            "rule": decision.rule.rule,
            "tier": decision.rule.tier.value,
            "flags": sorted(flag.value for flag in decision.rule.flags),
            "review": (
                {
                    "verdict": decision.review.verdict.value,
                    "risk": decision.review.risk,
                    "reason": decision.review.reason,
                    "model": decision.review.model,
                }
                if decision.review
                else None
            ),
            "answer": decision.answer.value if decision.answer else None,
            "seconds": round(seconds, 3),
        }
        self._write(entry)

    def event(self, kind: str, **fields: object) -> None:
        """Record something that is not a single call, such as a plan approval."""
        if self.path is not None:
            self._write({"time": _now(), "event": kind, **fields})

    def _write(self, entry: dict) -> None:
        assert self.path is not None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # One write call per entry keeps concurrent guards from interleaving lines.
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(entry) + "\n").encode())
        finally:
            os.close(fd)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")
