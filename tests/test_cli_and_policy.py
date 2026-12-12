import io

import pytest

from askfirst import Flag, Policy, Tier, ToolCall, classify
from askfirst.cli import main
from askfirst.config import build_guard, ntfy_from_env
from askfirst.demo import CALLS, run_demo


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("ASKFIRST_POLICY", "ASKFIRST_AUDIT", "ASKFIRST_NTFY_TOPIC",
                 "ASKFIRST_NTFY_REPLY_TOPIC", "ASKFIRST_REVIEWER"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(
    ("command", "code", "word"),
    [("ls -la", 0, "ALLOW"), ("rm -rf build", 1, "REVIEW"), ("rm -rf /", 2, "DENY")],
)
def test_check_prints_the_tier_and_sets_the_exit_code(command, code, word, workspace, capsys):
    assert main(["check", command, "--workspace", str(workspace)]) == code
    assert capsys.readouterr().out.startswith(word)


def test_offline_demo_covers_every_way_a_call_can_end():
    out = io.StringIO()
    decisions = run_demo(out)
    assert len(decisions) == len(CALLS)
    assert {(d.allowed, d.decided_by) for d in decisions} == {
        (True, "rules"), (False, "rules"), (True, "reviewer"), (False, "reviewer"),
        (True, "human"), (False, "human"),
    }
    assert "phone notification" in out.getvalue()


def test_demo_command_runs(capsys):
    assert main(["demo"]) == 0
    assert "rm -rf ~" in capsys.readouterr().out


def test_live_demo_and_ping_need_topics(capsys):
    assert main(["demo", "--live"]) == 2
    assert main(["ping"]) == 2


def test_policy_file(tmp_path, workspace):
    path = tmp_path / "policy.toml"
    path.write_text(
        f'workspace = "{workspace}"\n'
        'human_only = ["privileged", "opaque", "deletes"]\n'
        'sensitive_patterns = ["*.secret"]\n'
        "ask_timeout_seconds = 30\n"
        "[readonly_commands.tree]\n"
        'flags = "ad"\n'
        'value_flags = "L"\n'
        'long = ["dirsfirst"]\n'
    )
    policy = Policy.load(path)

    def sh(command):
        return classify(ToolCall("run_command", {"command": command}), policy)

    assert sh("tree").tier is Tier.ALLOW
    assert sh("tree -ad -L 2 --dirsfirst src").tier is Tier.ALLOW
    assert sh("tree -o out.txt").tier is Tier.REVIEW
    assert sh("tree --dirsf").tier is Tier.REVIEW
    assert sh("cat token.secret").tier is Tier.DENY
    assert sh("cat .env").tier is Tier.ALLOW  # the default patterns were replaced
    assert Flag.DELETES in policy.human_only and policy.ask_timeout_seconds == 30
    # The policy file protects itself.
    assert sh(f"echo x > {path}").tier is Tier.DENY


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ('human_onyl = ["privileged"]\n', "human_onyl"),
        ('sensitive_patterns = ".env"\n', "sensitive_patterns"),
        ('ask_timeout_seconds = "soon"\n', "ask_timeout_seconds"),
        ('[readonly_commands]\nyq = "-i"\n', "readonly_commands.yq"),
        ('[readonly_commands.yq]\nflags = ["e"]\n', "flags"),
        ('[readonly_commands.yq]\ndeny = "i"\n', "deny"),
    ],
)
def test_policy_file_with_a_typo_or_wrong_type_is_an_error(tmp_path, text, match):
    path = tmp_path / "policy.toml"
    path.write_text(text)
    with pytest.raises(ValueError, match=match):
        Policy.load(path)


def test_example_policy_loads():
    policy = Policy.load("examples/policy.toml")
    assert "tree" in policy.readonly_commands


def test_guard_is_built_from_the_environment(workspace, tmp_path):
    env = {
        "ASKFIRST_AUDIT": str(tmp_path / "audit.jsonl"),
        "ASKFIRST_REVIEWER": "off",
        "ASKFIRST_NTFY_TOPIC": "asks-abc",
        "ASKFIRST_NTFY_REPLY_TOPIC": "replies-abc",
        "ASKFIRST_NTFY_SERVER": "https://ntfy.example.com/",
    }
    guard = build_guard("Task.", workspace=workspace, env=env)
    assert guard.channel.server == "https://ntfy.example.com"
    assert guard.audit.path == tmp_path / "audit.jsonl"
    assert type(guard.reviewer).__name__ == "NoReviewer"
    assert ntfy_from_env({"ASKFIRST_NTFY_TOPIC": "only-one"}) is None
