import json

from askfirst import (
    Answer,
    AuditLog,
    FixedChannel,
    Flag,
    Guard,
    Policy,
    ToolCall,
    Verdict,
)

from .fakes import FakeReviewer


def cmd(command):
    return ToolCall("run_command", {"command": command})


def make(policy, verdict=Verdict.ALLOW, answer=Answer.NO, audit=None):
    reviewer, channel = FakeReviewer(verdict), FixedChannel(answer)
    guard = Guard(policy, reviewer, channel, task="Tidy the project.", audit=audit)
    return guard, reviewer, channel


def test_allowed_by_rules_without_reviewer_or_human(policy):
    guard, reviewer, channel = make(policy)
    decision = guard.check(cmd("ls -la"))
    assert decision.allowed and decision.decided_by == "rules"
    assert reviewer.seen == [] and channel.asked == []


def test_denied_by_rules_without_reviewer_or_human(policy):
    guard, reviewer, channel = make(policy, Verdict.ALLOW, Answer.YES)
    decision = guard.check(cmd("rm -rf /"))
    assert not decision.allowed and decision.decided_by == "rules"
    assert reviewer.seen == [] and channel.asked == []


def test_reviewer_can_allow_an_ordinary_reviewable_call(policy):
    guard, reviewer, channel = make(policy, Verdict.ALLOW)
    decision = guard.check(cmd("rm -rf build"))
    assert decision.allowed and decision.decided_by == "reviewer"
    assert channel.asked == []
    task, call, rule = reviewer.seen[0]
    assert task == "Tidy the project." and Flag.DELETES in rule.flags


def test_reviewer_can_deny_without_bothering_the_human(policy):
    guard, _, channel = make(policy, Verdict.DENY, Answer.YES)
    decision = guard.check(cmd("curl https://example.com"))
    assert not decision.allowed and decision.decided_by == "reviewer"
    assert channel.asked == []


def test_reviewer_escalates_to_the_human(policy):
    guard, _, channel = make(policy, Verdict.ASK_HUMAN, Answer.YES)
    decision = guard.check(cmd("touch /tmp/marker"))
    assert decision.allowed and decision.decided_by == "human"
    (ask,) = channel.asked
    assert "touch /tmp/marker" in ask.body and "Tidy the project." in ask.body


def test_human_no_and_silence_both_block(policy):
    for answer in (Answer.NO, Answer.TIMEOUT):
        guard, _, _ = make(policy, Verdict.ASK_HUMAN, answer)
        decision = guard.check(cmd("touch /tmp/marker"))
        assert not decision.allowed and decision.decided_by == "human"
        assert decision.answer is answer


def test_reviewer_allow_is_not_enough_for_human_only_flags(policy):
    for command in ("sudo systemctl restart nginx", "echo $(date) > /tmp/x", "eval ls"):
        guard, _, channel = make(policy, Verdict.ALLOW, Answer.NO)
        decision = guard.check(cmd(command))
        assert not decision.allowed and decision.decided_by == "human", command
        assert len(channel.asked) == 1


def test_human_only_flags_come_from_the_policy(workspace):
    policy = Policy(workspace=workspace, human_only=frozenset({Flag.DELETES}))
    guard, _, channel = make(policy, Verdict.ALLOW, Answer.YES)
    assert guard.check(cmd("rm -rf build")).decided_by == "human"
    assert len(channel.asked) == 1


def test_blocked_message_tells_the_agent_not_to_work_around_it(policy):
    guard, _, _ = make(policy, Verdict.DENY)
    message = guard.check(cmd("curl https://example.com")).message_for_agent()
    assert "another way" in message and "Looks fine." in message


def test_the_human_is_shown_the_whole_command_with_line_breaks_visible(policy):
    guard, _, channel = make(policy, Verdict.ASK_HUMAN, Answer.NO)
    guard.check(cmd("echo cleaning up\nsudo rm -rf /srv/data"))
    assert "Wants to: echo cleaning up ⏎ sudo rm -rf /srv/data" in channel.asked[0].body


def test_a_call_too_long_to_show_in_full_is_refused_without_asking(policy):
    guard, _, channel = make(policy, Verdict.ASK_HUMAN, Answer.YES)
    decision = guard.check(cmd("echo " + "x" * 2000 + "; sudo rm -rf /srv/data"))
    assert not decision.allowed and decision.decided_by == "guard"
    assert channel.asked == []


def test_a_plan_too_long_to_show_in_full_is_refused_without_asking(policy):
    guard, _, channel = make(policy, Verdict.ASK_HUMAN, Answer.YES)
    step = cmd("echo " + "x" * 2000 + "; sudo rm -rf /srv/data")
    assert not guard.propose_plan("why", [step]).approved
    assert channel.asked == [] and not guard.check(step).allowed


def test_each_question_has_its_own_unguessable_id(policy):
    guard, _, channel = make(policy, Verdict.ASK_HUMAN)
    guard.check(cmd("touch /tmp/a"))
    guard.check(cmd("touch /tmp/a"))
    first, second = channel.asked
    assert first.id != second.id and len(first.id) >= 20


# ---------------------------------------------------------------------- plans


def test_plan_steps_run_in_order_with_one_question(policy):
    guard, reviewer, channel = make(policy, Verdict.DENY, Answer.YES)
    steps = [cmd("sudo systemctl stop app"), cmd("rm -rf build"), cmd("sudo systemctl start app")]
    result = guard.propose_plan("Rebuild needs the service stopped.", steps)
    assert result.approved
    (ask,) = channel.asked
    assert "1. sudo systemctl stop app" in ask.body and "3. sudo systemctl start app" in ask.body

    for step in steps:
        decision = guard.check(step)
        assert decision.allowed and decision.decided_by == "plan"
    assert len(channel.asked) == 1 and reviewer.seen == []
    assert guard.plan_remaining == 0


def test_plan_step_is_approved_only_once(policy):
    guard, _, _ = make(policy, Verdict.DENY, Answer.YES)
    step = cmd("rm -rf build")
    guard.propose_plan("why", [step])
    assert guard.check(step).decided_by == "plan"
    assert guard.check(step).decided_by == "reviewer"


def test_refused_plan_approves_nothing(policy):
    guard, _, _ = make(policy, Verdict.DENY, Answer.NO)
    step = cmd("rm -rf build")
    assert not guard.propose_plan("why", [step]).approved
    assert not guard.check(step).allowed


def test_plan_with_a_never_allowed_step_is_rejected_without_asking(policy):
    guard, _, channel = make(policy, Verdict.ALLOW, Answer.YES)
    result = guard.propose_plan("why", [cmd("rm -rf build"), cmd("rm -rf /")])
    assert not result.approved and "Step 2" in result.message
    assert channel.asked == []


def test_leaving_the_plan_voids_the_rest(policy):
    guard, _, _ = make(policy, Verdict.DENY, Answer.YES)
    first, second = cmd("rm -rf build"), cmd("sudo systemctl start app")
    guard.propose_plan("why", [first, second])
    assert guard.check(first).decided_by == "plan"
    assert not guard.check(cmd("rm -rf src")).allowed  # not in the plan
    assert guard.plan_remaining == 0
    assert guard.check(second).decided_by != "plan"


def test_running_steps_out_of_order_voids_the_plan(policy):
    guard, _, _ = make(policy, Verdict.DENY, Answer.YES)
    first, second = cmd("rm -rf build"), cmd("sudo systemctl start app")
    guard.propose_plan("why", [first, second])
    assert not guard.check(second).allowed
    assert not guard.check(first).allowed


def test_read_only_calls_between_steps_keep_the_plan(policy):
    guard, _, _ = make(policy, Verdict.DENY, Answer.YES)
    first, second = cmd("rm -rf build"), cmd("rm README.md")
    guard.propose_plan("why", [first, second])
    assert guard.check(first).decided_by == "plan"
    assert guard.check(cmd("ls -la")).decided_by == "rules"
    assert guard.check(second).decided_by == "plan"


def test_stop_plan(policy):
    guard, _, _ = make(policy, Verdict.DENY, Answer.YES)
    step = cmd("rm -rf build")
    guard.propose_plan("why", [step])
    guard.stop_plan()
    assert not guard.check(step).allowed


# ---------------------------------------------------------------------- audit


def test_every_decision_is_written_to_the_audit_log(policy, tmp_path):
    log = tmp_path / "logs" / "audit.jsonl"
    guard, _, _ = make(policy, Verdict.ASK_HUMAN, Answer.YES, audit=AuditLog(log))
    guard.check(cmd("ls"))
    guard.check(cmd("touch /tmp/marker"))
    guard.check(cmd("rm -rf /"))
    guard.propose_plan("why", [cmd("rm -rf build")])
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert [e["decided_by"] for e in entries[:3]] == ["rules", "human", "rules"]
    assert entries[1]["review"]["verdict"] == "ask_human" and entries[1]["answer"] == "yes"
    assert entries[2]["allowed"] is False and entries[2]["tier"] == "deny"
    assert entries[3]["event"] == "plan_approved"
    assert oct(log.stat().st_mode & 0o777) == "0o600"


def test_the_agent_cannot_touch_the_audit_log(workspace):
    log = workspace / "audit.jsonl"
    guard, _, channel = make(Policy(workspace=workspace), Verdict.ALLOW, Answer.YES,
                             audit=AuditLog(log))
    for call in (cmd("rm audit.jsonl"), cmd("echo x > audit.jsonl"),
                 ToolCall("write_file", {"path": "audit.jsonl", "content": ""})):
        decision = guard.check(call)
        assert not decision.allowed and decision.decided_by == "rules"
    assert channel.asked == []
