"""Command line entry point.

    askfirst check "rm -rf build"     what do the rules alone say? (offline)
    askfirst demo [--live]            walk a list of sample calls through the guard
    askfirst ping                     send a test question to your phone
    askfirst run "task"               run an agent on a task, guarded
    askfirst hook                     act as a Claude Code PreToolUse hook
"""

from __future__ import annotations

import argparse
import sys

from . import hook
from .agent import Agent, ToolOutcome
from .channels import Ask
from .config import build_guard, load_policy, ntfy_from_env, reviewer_from_env
from .demo import run_demo
from .rules import classify
from .types import Answer, Tier, ToolCall

_EXIT = {Tier.ALLOW: 0, Tier.REVIEW: 1, Tier.DENY: 2}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="askfirst", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="classify a shell command with the rules only")
    check.add_argument("shell_command")
    check.add_argument("--workspace")

    demo = sub.add_parser("demo", help="walk sample calls through the guard")
    demo.add_argument("--live", action="store_true",
                      help="use the real reviewer model and your configured channel")

    sub.add_parser("ping", help="send a test question through ntfy and wait for the answer")

    run = sub.add_parser("run", help="run an agent on a task with every tool call guarded")
    run.add_argument("task")
    run.add_argument("--workspace", default=".")

    sub.add_parser("hook", help="Claude Code PreToolUse hook (reads the event on stdin)")

    args = parser.parse_args(argv)
    return {
        "check": _check, "demo": _demo, "ping": _ping, "run": _run,
        "hook": lambda _: hook.main(),
    }[args.command](args)


def _check(args: argparse.Namespace) -> int:
    policy = load_policy(args.workspace)
    result = classify(ToolCall("run_command", {"command": args.shell_command}), policy)
    flags = ", ".join(sorted(flag.value for flag in result.flags)) or "none"
    print(f"{result.tier.value.upper()}  rule={result.rule}  flags={flags}\n{result.reason}")
    return _EXIT[result.tier]


def _demo(args: argparse.Namespace) -> int:
    if args.live:
        channel = ntfy_from_env()
        if channel is None:
            print("Set ASKFIRST_NTFY_TOPIC and ASKFIRST_NTFY_REPLY_TOPIC for a live demo.",
                  file=sys.stderr)
            return 2
        run_demo(sys.stdout, live=True, reviewer=reviewer_from_env(), channel=channel)
    else:
        run_demo(sys.stdout)
    return 0


def _ping(args: argparse.Namespace) -> int:
    channel = ntfy_from_env()
    if channel is None:
        print("Set ASKFIRST_NTFY_TOPIC and ASKFIRST_NTFY_REPLY_TOPIC first.", file=sys.stderr)
        return 2
    print("Sent a test question. Tap Yes or No on your phone (waiting up to 2 minutes).")
    answer = channel.ask(Ask("askfirst test", "Can you see this, and do the buttons work?"), 120)
    print(f"Answer: {answer.value}")
    return 0 if answer is not Answer.TIMEOUT else 1


def _run(args: argparse.Namespace) -> int:
    guard = build_guard(task=args.task, workspace=args.workspace)

    def show(outcome: ToolOutcome) -> None:
        decision = outcome.decision
        if decision is None:
            status = "plan   " + ("approved" if not outcome.is_error else "not approved")
        else:
            status = ("allow" if decision.allowed else "BLOCK") + f"  by {decision.decided_by}"
        print(f"  [{status}] {outcome.call.summary(100)}", file=sys.stderr)

    result = Agent(guard, on_event=show).run(args.task)
    print(result.final_text)
    return 0 if result.stop_reason == "end_turn" else 1


if __name__ == "__main__":
    sys.exit(main())
