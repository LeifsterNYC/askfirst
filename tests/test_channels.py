import io
import json
import urllib.parse

import pytest

from askfirst import Answer, Ask, ConsoleChannel, NtfyChannel

from .fakes import LocalServer, json_handler


class FakeNtfy:
    """Enough of an ntfy server to publish to topics and poll them."""

    def __init__(self):
        self.topics = {}
        self.published = []
        self.on_poll = None

    def routes(self, method, path, body, headers):
        parsed = urllib.parse.urlparse(path)
        if method == "POST" and parsed.path == "/":
            payload = json.loads(body)
            self.published.append((payload, headers))
            return 200, b"{}"
        topic = parsed.path.strip("/").split("/")[0]
        if method == "POST":
            self.topics.setdefault(topic, []).append(body.decode())
            return 200, b"{}"
        if self.on_poll:
            self.on_poll(self)
        lines = [json.dumps({"event": "open", "topic": topic})]
        lines += [json.dumps({"event": "message", "topic": topic, "message": m})
                  for m in self.topics.get(topic, [])]
        return 200, "\n".join(lines).encode()


def channel_for(server, **kwargs):
    return NtfyChannel("asks", "replies", server=server.url, poll_interval=0.01, **kwargs)


def tap(label):
    """Do what the phone does when a button is pressed."""

    def press(ntfy):
        if ntfy.topics.get("replies"):
            return
        payload, _ = ntfy.published[-1]
        action = next(a for a in payload["actions"] if a["label"] == label)
        ntfy.topics.setdefault("replies", []).append(action["body"])

    return press


@pytest.mark.parametrize(("label", "answer"), [("Yes", Answer.YES), ("No", Answer.NO)])
def test_button_press_answers_the_question(label, answer):
    ntfy = FakeNtfy()
    ntfy.on_poll = tap(label)
    with LocalServer(json_handler(ntfy.routes)) as server:
        result = channel_for(server).ask(Ask("Allow: rm -rf build", "details"), timeout=5)
    assert result is answer
    payload, _ = ntfy.published[0]
    assert payload["topic"] == "asks" and payload["title"] == "Allow: rm -rf build"
    assert [a["label"] for a in payload["actions"]] == ["Yes", "No"]
    assert all(a["url"].endswith("/replies") for a in payload["actions"])


def test_silence_times_out():
    ntfy = FakeNtfy()
    with LocalServer(json_handler(ntfy.routes)) as server:
        assert channel_for(server).ask(Ask("t", "b"), timeout=0.05) is Answer.TIMEOUT


def test_replies_to_other_questions_and_stray_messages_are_ignored():
    ntfy = FakeNtfy()
    ntfy.topics["replies"] = ["yes", "yes someone-elses-id", "YES please", "{}", "yes  "]
    with LocalServer(json_handler(ntfy.routes)) as server:
        assert channel_for(server).ask(Ask("t", "b"), timeout=0.05) is Answer.TIMEOUT


def test_a_failed_publish_is_a_no():
    def routes(method, path, body, headers):
        return 403, b"{}"

    with LocalServer(json_handler(routes)) as server:
        assert channel_for(server).ask(Ask("t", "b"), timeout=5) is Answer.NO


def test_an_unreachable_server_is_a_no():
    channel = NtfyChannel("asks", "replies", server="http://127.0.0.1:9", poll_interval=0.01)
    assert channel.ask(Ask("t", "b"), timeout=0.05) is Answer.NO


def test_token_is_sent_but_never_put_in_the_notification():
    ntfy = FakeNtfy()
    ntfy.on_poll = tap("Yes")
    with LocalServer(json_handler(ntfy.routes)) as server:
        channel_for(server, token="tk_secret").ask(Ask("t", "b"), timeout=5)
    payload, headers = ntfy.published[0]
    assert headers["Authorization"] == "Bearer tk_secret"
    assert "tk_secret" not in json.dumps(payload)
    assert "headers" not in payload["actions"][0]


def test_buttons_get_the_reply_token_when_there_is_one():
    ntfy = FakeNtfy()
    ntfy.on_poll = tap("Yes")
    with LocalServer(json_handler(ntfy.routes)) as server:
        channel_for(server, token="tk_full", reply_token="tk_reply_only").ask(Ask("t", "b"), 5)
    payload, headers = ntfy.published[0]
    assert headers["Authorization"] == "Bearer tk_full"
    assert "tk_full" not in json.dumps(payload)
    assert payload["actions"][1]["headers"] == {"Authorization": "Bearer tk_reply_only"}


def test_topics_must_differ():
    with pytest.raises(ValueError):
        NtfyChannel("same", "same")


@pytest.mark.parametrize(
    ("typed", "answer"),
    [("y\n", Answer.YES), ("YES\n", Answer.YES), ("n\n", Answer.NO), ("\n", Answer.NO),
     ("", Answer.NO), ("maybe\n", Answer.NO)],
)
def test_console_channel_defaults_to_no(typed, answer):
    out = io.StringIO()
    assert ConsoleChannel(io.StringIO(typed), out).ask(Ask("Title", "Body"), 1) is answer
    assert "Title" in out.getvalue() and "Body" in out.getvalue()
