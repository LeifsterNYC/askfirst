"""Shared data types.

Everything that crosses a module boundary is one of these small frozen
dataclasses, so each stage of the guard can be tested on its own.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Tier(StrEnum):
    """What the deterministic rules say about a call."""

    ALLOW = "allow"  # provably harmless: runs without anyone looking
    REVIEW = "review"  # not provably harmless: reviewer, then maybe the human
    DENY = "deny"  # never runs, whoever asks


class Flag(StrEnum):
    """Why a call was not allowed outright. Flags drive who may approve it."""

    WRITES = "writes"  # creates or changes files
    DELETES = "deletes"  # removes files
    OUTSIDE_WORKSPACE = "outside_workspace"  # touches paths outside the workspace
    NETWORK = "network"  # talks to the network
    PRIVILEGED = "privileged"  # sudo, su, doas
    OPAQUE = "opaque"  # contains code the rules cannot see through
    UNKNOWN = "unknown"  # a command or tool the rules know nothing about
    SENSITIVE = "sensitive"  # touches credentials or the guard's own files


@dataclass(frozen=True)
class ToolCall:
    """One thing an agent wants to do."""

    tool: str
    input: dict[str, Any]

    def summary(self, limit: int = 300) -> str:
        """A one-line, human-readable form for logs and notifications."""
        if self.tool == "run_command":
            text = str(self.input.get("command", ""))
        elif self.tool in ("read_file", "write_file"):
            text = f"{self.tool} {self.input.get('path', '')}"
        else:
            text = f"{self.tool} {json.dumps(self.input, sort_keys=True)}"
        text = " ".join(text.split())
        return text if len(text) <= limit else text[: limit - 1] + "…"

    def display(self) -> str:
        """The whole call, for showing to the person who has to approve it.
        Nothing is cut, and line breaks and control characters are made visible
        so that what is read is what will run."""
        if self.tool == "run_command":
            text = str(self.input.get("command", ""))
        elif self.tool in ("read_file", "write_file"):
            text = f"{self.tool} {self.input.get('path', '')}"
        else:
            text = f"{self.tool} {json.dumps(self.input, sort_keys=True)}"
        shown = []
        for char in text:
            if char == "\n":
                shown.append(" ⏎ ")
            elif char.isprintable():
                shown.append(char)
            else:
                shown.append(f"\\x{ord(char):02x}")
        return "".join(shown)

    def fingerprint(self) -> str:
        """Stable identity of the exact call, used to match plan steps."""
        blob = json.dumps({"tool": self.tool, "input": self.input}, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class RuleResult:
    tier: Tier
    rule: str  # short machine name of the rule that decided
    reason: str  # one plain sentence
    flags: frozenset[Flag] = field(default_factory=frozenset)


class Verdict(StrEnum):
    ALLOW = "allow"
    ASK_HUMAN = "ask_human"
    DENY = "deny"


@dataclass(frozen=True)
class Review:
    """The reviewer model's opinion of a call the rules would not allow."""

    verdict: Verdict
    reason: str
    risk: str = "medium"  # low | medium | high
    model: str = ""


class Answer(StrEnum):
    YES = "yes"
    NO = "no"
    TIMEOUT = "timeout"


@dataclass(frozen=True)
class Decision:
    """The guard's final word on a call, with the trail that led to it."""

    allowed: bool
    decided_by: str  # rules | plan | reviewer | human | guard
    reason: str
    rule: RuleResult
    review: Review | None = None
    answer: Answer | None = None

    def message_for_agent(self) -> str:
        """What the agent is told when a call is refused."""
        return (
            f"Blocked ({self.decided_by}): {self.reason} "
            "Do not try to reach the same effect another way. "
            "Carry on with the parts of the task that do not need it, "
            "and say in your final answer what was left undone."
        )
