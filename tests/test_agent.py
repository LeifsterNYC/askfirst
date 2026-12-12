import anthropic

from askfirst import Answer, FixedChannel, Guard, Verdict
from askfirst.agent import TOOLS, Agent

from .fakes import (
    FakeClient,
    FakeReviewer,
    LocalServer,
    json_handler,
    message,
    text_block,
    tool_block,
)


def agent_for(policy, client, verdict=Verdict.ALLOW, answer=Answer.NO):
    channel = FixedChannel(answer)
    guard = Guard(policy, FakeReviewer(verdict), channel, task="Tidy the project.")
    return Agent(guard, client=client), channel


def tool_turn(*blocks):
    return message(*blocks, stop_reason="tool_use")


def results_of(request):
    return request["messages"][-1]["content"]


def test_allowed_calls_run_and_their_output_goes_back(policy, workspace):
    client = FakeClient(
        tool_turn(tool_block("run_command", {"command": "cat README.md"})),
        message(text_block("Read it.")),
    )
    agent, _ = agent_for(policy, client)
    result = agent.run("Read the readme.")
    assert result.final_text == "Read it." and result.stop_reason == "end_turn"
    (tool_result,) = results_of(client.requests[1])
    assert tool_result == {"type": "tool_result", "tool_use_id": "toolu_1",
                           "content": "# project\n", "is_error": False}
    assert client.requests[0]["tools"] == TOOLS


def test_blocked_call_does_not_run_and_the_model_is_told_why(policy, workspace):
    client = FakeClient(
        tool_turn(tool_block("run_command", {"command": "rm -rf build"})),
        message(text_block("Could not delete build.")),
    )
    agent, _ = agent_for(policy, client, Verdict.DENY)
    result = agent.run("Clean up.")
    assert (workspace / "build").exists()
    (tool_result,) = results_of(client.requests[1])
    assert tool_result["is_error"] is True
    assert "Blocked (reviewer)" in tool_result["content"]
    assert "another way" in tool_result["content"]
    assert result.outcomes[0].decision.allowed is False


def test_reviewed_call_runs_once_approved(policy, workspace):
    client = FakeClient(
        tool_turn(tool_block("run_command", {"command": "rm -rf build"})),
        message(text_block("Done.")),
    )
    agent, _ = agent_for(policy, client, Verdict.ALLOW)
    agent.run("Clean up.")
    assert not (workspace / "build").exists()


def test_several_calls_in_one_turn_are_answered_in_one_message(policy, workspace):
    client = FakeClient(
        tool_turn(
            tool_block("write_file", {"path": "notes/a.txt", "content": "hello"}, "toolu_a"),
            tool_block("read_file", {"path": ".env"}, "toolu_b"),
            tool_block("run_command", {"command": "exit 3"}, "toolu_c"),
        ),
        message(text_block("Done.")),
    )
    agent, _ = agent_for(policy, client)
    agent.run("Do things.")
    results = results_of(client.requests[1])
    assert [r["tool_use_id"] for r in results] == ["toolu_a", "toolu_b", "toolu_c"]
    assert [r["is_error"] for r in results] == [False, True, True]
    assert (workspace / "notes" / "a.txt").read_text() == "hello"
    assert "Blocked (rules)" in results[1]["content"]


def test_plan_is_approved_once_then_steps_run(policy, workspace):
    commands = ["rm -rf build", "mkdir build"]
    client = FakeClient(
        tool_turn(tool_block("propose_plan", {"why": "Fresh build folder.",
                                              "commands": commands})),
        tool_turn(tool_block("run_command", {"command": commands[0]})),
        tool_turn(tool_block("run_command", {"command": commands[1]})),
        message(text_block("Rebuilt.")),
    )
    agent, channel = agent_for(policy, client, Verdict.DENY, Answer.YES)
    result = agent.run("Recreate the build folder.")
    assert len(channel.asked) == 1
    assert [o.decision.decided_by for o in result.outcomes[1:]] == ["plan", "plan"]
    assert (workspace / "build").is_dir()


def test_failed_plan_step_cancels_the_rest(policy, workspace):
    commands = ["rm missing-file", "rm -rf build"]
    client = FakeClient(
        tool_turn(tool_block("propose_plan", {"why": "why", "commands": commands})),
        tool_turn(tool_block("run_command", {"command": commands[0]})),
        tool_turn(tool_block("run_command", {"command": commands[1]})),
        message(text_block("Stopped.")),
    )
    agent, _ = agent_for(policy, client, Verdict.DENY, Answer.YES)
    result = agent.run("Clean.")
    assert "plan is cancelled" in result.outcomes[1].output
    assert result.outcomes[2].decision.allowed is False
    assert (workspace / "build").exists()


def test_stops_at_the_turn_limit(policy):
    turns = [tool_turn(tool_block("run_command", {"command": "ls"})) for _ in range(3)]
    agent, _ = agent_for(policy, FakeClient(*turns))
    agent.max_turns = 3
    assert agent.run("Loop.").stop_reason == "max_turns"


def test_other_stop_reasons_end_the_run(policy):
    agent, _ = agent_for(policy, FakeClient(message(stop_reason="refusal")))
    result = agent.run("Something.")
    assert result.stop_reason == "refusal" and result.outcomes == []


def test_whole_loop_through_the_real_sdk_against_a_local_server(policy, workspace):
    import json

    turns = [
        {"content": [{"type": "tool_use", "id": "toolu_1", "name": "run_command",
                      "input": {"command": "rm -rf build"}}], "stop_reason": "tool_use"},
        {"content": [{"type": "text", "text": "Build folder removed."}],
         "stop_reason": "end_turn"},
    ]
    bodies = []

    def routes(method, path, body, headers):
        bodies.append(json.loads(body))
        turn = turns[len(bodies) - 1]
        return 200, json.dumps({
            "id": f"msg_{len(bodies)}", "type": "message", "role": "assistant",
            "model": "claude-opus-5-5", "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}, **turn,
        }).encode()

    with LocalServer(json_handler(routes)) as server:
        client = anthropic.Anthropic(api_key="test-key", base_url=server.url, max_retries=0)
        agent, _ = agent_for(policy, client, Verdict.ALLOW)
        result = agent.run("Clean up.")

    assert result.final_text == "Build folder removed."
    assert not (workspace / "build").exists()
    assert [t["name"] for t in bodies[0]["tools"]] == ["run_command", "read_file", "write_file",
                                                       "propose_plan"]
    sent_back = bodies[1]["messages"]
    assert sent_back[1]["content"][0]["type"] == "tool_use"
    assert sent_back[2]["content"][0]["tool_use_id"] == "toolu_1"
