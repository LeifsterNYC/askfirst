"""Builds a guard from environment variables, for the CLI and the hook.

    ASKFIRST_POLICY             path to a policy TOML file
    ASKFIRST_AUDIT              path of the audit log (JSON Lines)
    ASKFIRST_REVIEWER           "off" sends every reviewable call to the human
    ASKFIRST_REVIEWER_MODEL     reviewer model id
    ASKFIRST_AGENT_MODEL        agent model id (askfirst run)
    ASKFIRST_NTFY_TOPIC         ntfy topic the questions are published to
    ASKFIRST_NTFY_REPLY_TOPIC   ntfy topic the Yes/No buttons publish to
    ASKFIRST_NTFY_SERVER        ntfy server, default https://ntfy.sh
    ASKFIRST_NTFY_TOKEN         access token for a protected ntfy server
    ASKFIRST_NTFY_REPLY_TOKEN   token given to the Yes/No buttons; should only be
                                able to write to the reply topic
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from .audit import AuditLog
from .channels import Channel, ConsoleChannel, NtfyChannel
from .guard import Guard
from .policy import Policy
from .reviewer import AnthropicReviewer, NoReviewer, Reviewer


def load_policy(
    workspace: str | Path | None = None,
    env: Mapping[str, str] = os.environ,
    default_workspace: str | Path | None = None,
) -> Policy:
    """``workspace`` wins over the policy file; ``default_workspace`` is only
    used when neither it nor the policy file names one."""
    if env.get("ASKFIRST_POLICY"):
        return Policy.load(env["ASKFIRST_POLICY"], workspace=workspace,
                           default_workspace=default_workspace)
    chosen = workspace or default_workspace
    return Policy(workspace=Path(chosen)) if chosen else Policy()


def ntfy_from_env(env: Mapping[str, str] = os.environ) -> NtfyChannel | None:
    topic, reply = env.get("ASKFIRST_NTFY_TOPIC"), env.get("ASKFIRST_NTFY_REPLY_TOPIC")
    if not topic or not reply:
        return None
    return NtfyChannel(
        topic=topic,
        reply_topic=reply,
        server=env.get("ASKFIRST_NTFY_SERVER", "https://ntfy.sh"),
        token=env.get("ASKFIRST_NTFY_TOKEN") or None,
        reply_token=env.get("ASKFIRST_NTFY_REPLY_TOKEN") or None,
    )


def reviewer_from_env(env: Mapping[str, str] = os.environ) -> Reviewer:
    if env.get("ASKFIRST_REVIEWER", "").lower() == "off":
        return NoReviewer()
    return AnthropicReviewer()


def build_guard(
    task: str,
    workspace: str | Path | None = None,
    channel: Channel | None = None,
    reviewer: Reviewer | None = None,
    env: Mapping[str, str] = os.environ,
    default_workspace: str | Path | None = None,
) -> Guard:
    return Guard(
        policy=load_policy(workspace, env, default_workspace),
        reviewer=reviewer or reviewer_from_env(env),
        channel=channel or ntfy_from_env(env) or ConsoleChannel(),
        task=task,
        audit=AuditLog(env.get("ASKFIRST_AUDIT")),
    )
