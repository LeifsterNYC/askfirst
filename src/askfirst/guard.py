"""The guard: rules, then the reviewer, then the human.

    call ──► rules ──► ALLOW ───────────────────────────────► run
                 │
                 ├──► DENY ─────────────────────────────────► refuse
                 │
                 └──► REVIEW ──► reviewer ──► deny ─────────► refuse
                                     │
                                     ├──► allow ────────────► run
                                     │    (unless a human-only flag is set)
                                     │
                                     └──► ask_human ──► phone ──► yes / no

Each stage can only make the outcome stricter than the stage before it would
have: the reviewer cannot rescue a call the rules denied, and nothing lets a
call skip the human when the policy says the human must see it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from .audit import AuditLog
from .channels import Ask, Channel
from .policy import Policy
from .reviewer import Reviewer
from .rules import classify
from .types import Answer, Decision, Review, RuleResult, Tier, ToolCall, Verdict

# The longest call, or plan, that will be put in front of the human. Longer
# ones are refused rather than shown cut short. (ntfy caps a message at 4096 bytes.)
MAX_SHOWN = 1500


@dataclass(frozen=True)
class PlanResult:
    approved: bool
    message: str


class Guard:
    def __init__(
        self,
        policy: Policy,
        reviewer: Reviewer,
        channel: Channel,
        task: str,
        audit: AuditLog | None = None,
    ):
        self.policy = policy
        self.reviewer = reviewer
        self.channel = channel
        self.task = task
        self.audit = audit or AuditLog(None)
        self._plan: list[ToolCall] = []
        if self.audit.path is not None:
            # The agent must never be able to rewrite its own audit trail.
            self.policy.protected_paths = (*self.policy.protected_paths, self.audit.path)

    # ------------------------------------------------------------------ calls

    def check(self, call: ToolCall) -> Decision:
        started = time.monotonic()
        decision = self._decide(call)
        self.audit.record(call, decision, time.monotonic() - started)
        return decision

    def _decide(self, call: ToolCall) -> Decision:
        rule = classify(call, self.policy)
        if rule.tier is Tier.DENY:
            self._void_plan()
            return Decision(False, "rules", rule.reason, rule)

        if self._plan:
            if call == self._plan[0]:
                self._plan.pop(0)
                return Decision(True, "plan", "This is the next step of the approved plan.", rule)
            if rule.tier is not Tier.ALLOW:
                # Anything risky that is not the next approved step means the
                # agent has left the plan, so the rest of the approval is void.
                self._void_plan()

        if rule.tier is Tier.ALLOW:
            return Decision(True, "rules", rule.reason, rule)

        review = self.reviewer.review(self.task, call, rule)
        if review.verdict is Verdict.DENY:
            return Decision(False, "reviewer", review.reason, rule, review)
        must_ask = bool(rule.flags & self.policy.human_only)
        if review.verdict is Verdict.ALLOW and not must_ask:
            return Decision(True, "reviewer", review.reason, rule, review)

        if len(call.display()) > MAX_SHOWN:
            # A person can only approve what they can read in full.
            return Decision(False, "guard", "The call is too long to show to a person in "
                            "full, so it cannot be approved.", rule, review)
        answer = self.channel.ask(self._ask_for(call, rule, review),
                                  self.policy.ask_timeout_seconds)
        if answer is Answer.YES:
            return Decision(True, "human", "Approved by the human.", rule, review, answer)
        reason = ("The human said no." if answer is Answer.NO
                  else "The human did not answer in time.")
        return Decision(False, "human", reason, rule, review, answer)

    def _ask_for(self, call: ToolCall, rule: RuleResult, review: Review) -> Ask:
        body = "\n".join(
            [
                f"Task: {_clip(self.task, 140)}",
                f"Wants to: {call.display()}",
                f"Flagged because: {rule.reason}",
                f"Reviewer ({review.risk} risk): {review.reason}",
            ]
        )
        return Ask(title=f"Allow: {call.summary(60)}", body=body)

    # ------------------------------------------------------------------ plans

    def propose_plan(self, why: str, steps: list[ToolCall]) -> PlanResult:
        """Ask the human once for a whole sequence of exact calls.

        If approved, each step is then allowed only as the exact call that was
        shown, and only in order. Rules that deny a call still deny it.
        """
        if not steps:
            return PlanResult(False, "A plan needs at least one step.")
        for number, step in enumerate(steps, 1):
            rule = classify(step, self.policy)
            if rule.tier is Tier.DENY:
                self.audit.event("plan_rejected", why=why, step=step.summary(), reason=rule.reason)
                return PlanResult(False, f"Step {number} is never allowed: {rule.reason}")

        listing = "\n".join(f"{n}. {step.display()}" for n, step in enumerate(steps, 1))
        if len(listing) > MAX_SHOWN:
            return PlanResult(False, "The plan is too long to show to a person in full. "
                              "Propose fewer or shorter steps.")
        ask = Ask(
            title=f"Approve a {len(steps)}-step plan?",
            body=f"Task: {_clip(self.task, 140)}\nWhy: {_clip(why, 200)}\n{listing}",
        )
        answer = self.channel.ask(ask, self.policy.ask_timeout_seconds)
        approved = answer is Answer.YES
        self._plan = list(steps) if approved else []
        self.audit.event("plan_approved" if approved else "plan_refused", why=why,
                         steps=[s.summary() for s in steps], answer=answer.value)
        if approved:
            return PlanResult(True, "Approved. Run exactly these steps, in this order.")
        return PlanResult(False, "The human did not approve the plan.")

    def stop_plan(self) -> None:
        """Cancel what is left of the approved plan. Call this when a step
        fails: the human approved a sequence, not its remainder after a
        surprise."""
        self._void_plan()

    @property
    def plan_remaining(self) -> int:
        return len(self._plan)

    def _void_plan(self) -> None:
        if self._plan:
            self.audit.event("plan_voided", remaining=[s.summary() for s in self._plan])
        self._plan = []


def _clip(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
