"""Use the guard as a Claude Code ``PreToolUse`` hook.

Claude Code runs the hook before each tool call with a JSON description of the
call on stdin. This adapter maps the call onto the guard's own vocabulary and
prints a permission decision. Tools it has no opinion about produce no output,
which leaves Claude Code's normal permission flow in charge of them.

Without ntfy topics configured there is nobody for the hook to ask, so a call
that needs the human is handed back to Claude Code's own prompt ("ask").
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

from .channels import Ask, Channel
from .config import build_guard, ntfy_from_env
from .reviewer import Reviewer
from .types import Answer, ToolCall

_WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}


class _Defer:
    """Stands in for a channel when the hook has no way to reach the human."""

    def __init__(self) -> None:
        self.used = False

    def ask(self, ask: Ask, timeout: float) -> Answer:
        self.used = True
        return Answer.TIMEOUT


def to_call(event: Mapping[str, Any]) -> ToolCall | None:
    name = event.get("tool_name")
    tool_input = event.get("tool_input") or {}
    if name == "Bash":
        return ToolCall("run_command", {"command": tool_input.get("command", "")})
    if name == "Read":
        return ToolCall("read_file", {"path": tool_input.get("file_path", "")})
    if name in _WRITE_TOOLS:
        path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        return ToolCall("write_file", {"path": path})
    return None


def decide(
    event: Mapping[str, Any],
    env: Mapping[str, str] = os.environ,
    reviewer: Reviewer | None = None,
    channel: Channel | None = None,
) -> dict[str, Any] | None:
    call = to_call(event)
    if call is None:
        return None
    defer = _Defer()
    guard = build_guard(
        task=_task(env),
        # The workspace is fixed by the policy file, or else by the project
        # folder Claude Code was started in. The event's own cwd is the last
        # resort, because it moves when the agent changes directory.
        default_workspace=env.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or None,
        channel=channel or ntfy_from_env(env) or defer,
        reviewer=reviewer,
        env=env,
    )
    if event.get("cwd"):
        guard.policy.cwd = Path(event["cwd"])
    decision = guard.check(call)
    if decision.allowed:
        verdict, reason = "allow", decision.reason
    elif defer.used:
        review = decision.review.reason if decision.review else ""
        verdict, reason = "ask", f"{decision.rule.reason} {review}".strip()
    else:
        verdict, reason = "deny", decision.message_for_agent()
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": verdict,
            "permissionDecisionReason": reason,
        }
    }


def _task(env: Mapping[str, str]) -> str:
    if env.get("ASKFIRST_TASK_FILE"):
        with open(env["ASKFIRST_TASK_FILE"]) as handle:
            return handle.read().strip()
    return env.get("ASKFIRST_TASK", "(no task description was given)")


def main(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    try:
        event = json.load(stdin)
        output = decide(event)
    except Exception as error:  # a broken hook must block, not wave things through
        print(f"askfirst hook failed: {type(error).__name__}: {error}", file=sys.stderr)
        return 2  # exit code 2 tells Claude Code to block the call
    if output is not None:
        json.dump(output, stdout)
    return 0
