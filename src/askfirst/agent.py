"""A small agent loop on the Anthropic Messages API in which every tool call
goes through the guard before it runs.

The loop is written by hand rather than with an SDK helper because the gate
sits in the middle of it: a refused call is returned to the model as an error
result that says why, so the model can carry on with the rest of the task
instead of stalling or hunting for a workaround.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .guard import Guard
from .types import Decision, ToolCall

DEFAULT_MODEL = "claude-opus-5-5"
MAX_OUTPUT_CHARS = 20_000

SYSTEM_PROMPT = """\
You are an agent working in a project folder on someone's computer. Use the tools \
to do the task you are given.

Every tool call passes through a permission guard. Reading and changing files \
inside the project folder is normally allowed straight away. Anything else is \
checked by an independent reviewer and may be sent to the person's phone for a \
yes or no, which can take a few minutes.

If a call is blocked, the result says why. Do not look for another way to get the \
same effect: carry on with whatever does not depend on it, and say in your final \
answer what you could not do.

When the task needs several risky commands in a row, do the read-only checking \
first and then call propose_plan with the exact commands, so the person can \
approve all of them with one answer. After approval, run exactly those commands \
in that order.

Finish with a short plain summary of what you did and anything left undone."""

TOOLS: list[dict[str, Any]] = [
    {
        "name": "run_command",
        "description": "Run a shell command in the project folder and return its output.",
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_file",
        "description": "Read a text file. Relative paths are relative to the project folder.",
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "write_file",
        "description": "Create or replace a text file with the given content.",
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "propose_plan",
        "description": (
            "Ask the person to approve a sequence of exact shell commands with one answer. "
            "Use it before several risky commands that belong together."
        ),
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {
                "why": {"type": "string", "description": "One plain sentence."},
                "commands": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["why", "commands"],
            "additionalProperties": False,
        },
    },
]


@dataclass
class ToolOutcome:
    call: ToolCall
    decision: Decision | None  # None for propose_plan, which is not itself gated
    output: str
    is_error: bool


@dataclass
class RunResult:
    final_text: str
    outcomes: list[ToolOutcome] = field(default_factory=list)
    stop_reason: str = "end_turn"


class Agent:
    def __init__(
        self,
        guard: Guard,
        client: Any = None,
        model: str | None = None,
        max_turns: int = 40,
        on_event: Callable[[ToolOutcome], None] | None = None,
    ):
        if client is None:
            import anthropic

            client = anthropic.Anthropic()
        self.guard = guard
        self.client = client
        self.model = model or os.environ.get("ASKFIRST_AGENT_MODEL", DEFAULT_MODEL)
        self.max_turns = max_turns
        self.on_event = on_event or (lambda outcome: None)
        self.workspace = guard.policy.workspace

    def run(self, task: str) -> RunResult:
        messages: list[dict[str, Any]] = [{"role": "user", "content": task}]
        result = RunResult(final_text="")
        for _ in range(self.max_turns):
            response = self.client.messages.create(
                model=self.model,
                max_tokens=16000,
                system=SYSTEM_PROMPT,
                tools=TOOLS,
                messages=messages,
            )
            result.stop_reason = response.stop_reason
            text = "\n".join(b.text for b in response.content if b.type == "text").strip()
            if text:
                result.final_text = text
            if response.stop_reason != "tool_use":
                return result

            messages.append({"role": "assistant", "content": response.content})
            tool_results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                outcome = self.handle(ToolCall(block.name, dict(block.input)))
                result.outcomes.append(outcome)
                self.on_event(outcome)
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": outcome.output or "(no output)",
                        "is_error": outcome.is_error,
                    }
                )
            messages.append({"role": "user", "content": tool_results})
        result.stop_reason = "max_turns"
        return result

    # ------------------------------------------------------------------ tools

    def handle(self, call: ToolCall) -> ToolOutcome:
        """Gate one tool call and, if it is allowed, carry it out."""
        if call.tool == "propose_plan":
            commands = call.input.get("commands")
            if not isinstance(commands, list) or not all(isinstance(c, str) for c in commands):
                return ToolOutcome(call, None, "commands must be a list of strings.", True)
            steps = [ToolCall("run_command", {"command": c}) for c in commands]
            plan = self.guard.propose_plan(str(call.input.get("why", "")), steps)
            return ToolOutcome(call, None, plan.message, not plan.approved)

        decision = self.guard.check(call)
        if not decision.allowed:
            return ToolOutcome(call, decision, decision.message_for_agent(), True)
        try:
            output, failed = self._execute(call)
        except (OSError, UnicodeDecodeError, KeyError, TypeError) as error:
            output, failed = f"{type(error).__name__}: {error}", True
        if failed and self.guard.plan_remaining:
            # A failed step is a surprise; the rest of the plan needs a fresh yes.
            self.guard.stop_plan()
            output += "\nThis step failed, so the rest of the approved plan is cancelled."
        return ToolOutcome(call, decision, _clip(output), failed)

    def _execute(self, call: ToolCall) -> tuple[str, bool]:
        if call.tool == "run_command":
            try:
                done = subprocess.run(
                    call.input["command"], shell=True, cwd=self.workspace, capture_output=True,
                    text=True, errors="replace", timeout=120, stdin=subprocess.DEVNULL,
                )
            except subprocess.TimeoutExpired:
                return "The command did not finish within 120 seconds.", True
            output = done.stdout + done.stderr
            if done.returncode != 0:
                output += f"\n(exit code {done.returncode})"
            return output, done.returncode != 0
        path = self._path(call.input["path"])
        if call.tool == "read_file":
            return path.read_text(), False
        if call.tool == "write_file":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(call.input["content"])
            return f"Wrote {path}.", False
        return f"Unknown tool {call.tool}.", True

    def _path(self, raw: str) -> Path:
        return self.workspace / Path(raw).expanduser()


def _clip(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    half = MAX_OUTPUT_CHARS // 2
    skipped = len(text) - MAX_OUTPUT_CHARS
    return f"{text[:half]}\n… ({skipped} characters left out) …\n{text[-half:]}"
