import io
import json

from askfirst import Answer, FixedChannel, Verdict, hook

from .fakes import FakeReviewer


def event(tool, tool_input, cwd):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
            "cwd": str(cwd)}


def decision_of(output):
    inner = output["hookSpecificOutput"]
    assert inner["hookEventName"] == "PreToolUse"
    return inner["permissionDecision"]


def run(ev, verdict=Verdict.ALLOW, channel=None, env=None):
    return hook.decide(ev, env=env or {}, reviewer=FakeReviewer(verdict), channel=channel)


def test_read_only_command_is_allowed(workspace):
    assert decision_of(run(event("Bash", {"command": "git status"}, workspace))) == "allow"


def test_never_allowed_command_is_denied(workspace):
    output = run(event("Bash", {"command": "cat ~/.ssh/id_rsa"}, workspace))
    assert decision_of(output) == "deny"
    assert "credential" in output["hookSpecificOutput"]["permissionDecisionReason"]


def test_reviewer_decides_reviewable_commands(workspace):
    ev = event("Bash", {"command": "rm -rf build"}, workspace)
    assert decision_of(run(ev, Verdict.ALLOW)) == "allow"
    assert decision_of(run(ev, Verdict.DENY)) == "deny"


def test_without_a_channel_the_question_is_handed_back_to_claude_code(workspace):
    ev = event("Bash", {"command": "sudo systemctl restart nginx"}, workspace)
    output = run(ev, Verdict.ALLOW)
    assert decision_of(output) == "ask"
    assert "sudo" in output["hookSpecificOutput"]["permissionDecisionReason"]


def test_with_a_channel_the_human_answer_is_final(workspace):
    ev = event("Bash", {"command": "sudo systemctl restart nginx"}, workspace)
    assert decision_of(run(ev, channel=FixedChannel(Answer.YES))) == "allow"
    assert decision_of(run(ev, channel=FixedChannel(Answer.NO))) == "deny"


def test_file_tools_are_mapped(workspace):
    assert decision_of(run(event("Read", {"file_path": str(workspace / "README.md")},
                                 workspace))) == "allow"
    assert decision_of(run(event("Edit", {"file_path": str(workspace / "src/app.py")},
                                 workspace))) == "allow"
    assert decision_of(run(event("Write", {"file_path": str(workspace / ".env")},
                                 workspace))) == "deny"
    assert decision_of(run(event("Write", {"file_path": "/tmp/x"}, workspace),
                           Verdict.DENY)) == "deny"


def test_workspace_comes_from_the_policy_file_not_from_where_the_agent_wandered(
    workspace, tmp_path
):
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(f'workspace = "{workspace}"\n')
    env = {"ASKFIRST_POLICY": str(policy_file)}
    wandered = event("Read", {"file_path": "/etc/hostname"}, "/")
    assert decision_of(run(wandered, Verdict.DENY, env=env)) == "deny"
    # Without a policy file the project folder Claude Code started in is used.
    env = {"CLAUDE_PROJECT_DIR": str(workspace)}
    assert decision_of(run(wandered, Verdict.DENY, env=env)) == "deny"


def test_relative_paths_are_resolved_from_the_event_cwd(workspace):
    env = {"CLAUDE_PROJECT_DIR": str(workspace)}
    inside = event("Bash", {"command": "cat app.py"}, workspace / "src")
    assert decision_of(run(inside, Verdict.DENY, env=env)) == "allow"
    outside = event("Bash", {"command": "cat hostname"}, "/etc")
    assert decision_of(run(outside, Verdict.DENY, env=env)) == "deny"


def test_tools_without_a_mapping_get_no_opinion(workspace):
    assert run(event("WebSearch", {"query": "x"}, workspace)) is None


def test_task_comes_from_the_environment(workspace, tmp_path):
    reviewer = FakeReviewer()
    ev = event("Bash", {"command": "rm -rf build"}, workspace)
    hook.decide(ev, env={"ASKFIRST_TASK": "From env."}, reviewer=reviewer)
    task_file = tmp_path / "task.txt"
    task_file.write_text("From file.\n")
    hook.decide(ev, env={"ASKFIRST_TASK_FILE": str(task_file)}, reviewer=reviewer)
    assert [seen[0] for seen in reviewer.seen] == ["From env.", "From file."]


def test_main_prints_json(workspace, monkeypatch):
    for name in ("ASKFIRST_POLICY", "ASKFIRST_AUDIT"):
        monkeypatch.delenv(name, raising=False)
    stdin = io.StringIO(json.dumps(event("Bash", {"command": "ls"}, workspace)))
    stdout = io.StringIO()
    assert hook.main(stdin, stdout) == 0
    assert decision_of(json.loads(stdout.getvalue())) == "allow"


def test_main_blocks_when_the_hook_itself_breaks(capsys):
    assert hook.main(io.StringIO("not json"), io.StringIO()) == 2
    assert "askfirst hook failed" in capsys.readouterr().err
