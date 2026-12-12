"""Ways of asking the human a yes/no question.

``NtfyChannel`` sends a push notification with Yes and No buttons through
ntfy (https://ntfy.sh or a self-hosted server) and waits for the tap.
``ConsoleChannel`` asks on the terminal and waits for a line to be typed.
Anything other than a clear yes is a no; with ntfy, so is silence.
"""

from __future__ import annotations

import json
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, TextIO

from .types import Answer


@dataclass(frozen=True)
class Ask:
    title: str
    body: str
    # Unguessable and unique per question, so an old or forged reply cannot
    # answer a new question.
    id: str = field(default_factory=lambda: secrets.token_urlsafe(16))


class Channel(Protocol):
    def ask(self, ask: Ask, timeout: float) -> Answer: ...


class ConsoleChannel:
    def __init__(self, stdin: TextIO | None = None, stdout: TextIO | None = None):
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stderr

    def ask(self, ask: Ask, timeout: float) -> Answer:
        print(f"\n{ask.title}\n{ask.body}\nAllow? [y/N] ", end="", file=self.stdout, flush=True)
        line = self.stdin.readline()
        return Answer.YES if line.strip().lower() in ("y", "yes") else Answer.NO


class FixedChannel:
    """Always gives the same answer. For tests, demos and unattended runs
    where every question should be refused."""

    def __init__(self, answer: Answer = Answer.NO):
        self.answer = answer
        self.asked: list[Ask] = []

    def ask(self, ask: Ask, timeout: float) -> Answer:
        self.asked.append(ask)
        return self.answer


# (method, url, headers, body) -> (status, body)
Http = Callable[[str, str, dict[str, str], bytes | None], tuple[int, bytes]]


def _urllib_http(method: str, url: str, headers: dict[str, str],
                 body: bytes | None) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


class NtfyChannel:
    """Ask through ntfy push notifications.

    The question is published to ``topic``. Its Yes and No buttons each make
    the phone publish a short reply to ``reply_topic``, which this process
    polls. Nothing needs to be reachable from the internet: both directions
    are outbound HTTPS requests to the ntfy server.

    On a public server a topic name is the only secret, so use long random
    topic names there, or a self-hosted server with access tokens: ``token``
    for this process, and a write-only ``reply_token`` for the buttons.
    """

    def __init__(
        self,
        topic: str,
        reply_topic: str,
        server: str = "https://ntfy.sh",
        token: str | None = None,
        reply_token: str | None = None,
        poll_interval: float = 2.0,
        http: Http = _urllib_http,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        if topic == reply_topic:
            raise ValueError("topic and reply_topic must differ")
        self.topic = topic
        self.reply_topic = reply_topic
        self.server = server.rstrip("/")
        self.token = token
        # Whatever token the buttons carry is readable by anyone who can read
        # the question, so the main token is never put there. If the reply
        # topic needs one, pass a separate token that can only write to it.
        self.reply_token = reply_token
        self.poll_interval = poll_interval
        self._http = http
        self._sleep = sleep
        self._clock = clock

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def ask(self, ask: Ask, timeout: float) -> Answer:
        since = int(time.time()) - 1
        if not self._publish(ask):
            return Answer.NO  # could not ask, so nobody said yes
        deadline = self._clock() + timeout
        while True:
            answer = self._poll(ask, since)
            if answer is not None:
                return answer
            if self._clock() >= deadline:
                return Answer.TIMEOUT
            self._sleep(self.poll_interval)

    def _publish(self, ask: Ask) -> bool:
        reply_url = f"{self.server}/{urllib.parse.quote(self.reply_topic)}"

        def button(label: str, word: str) -> dict[str, Any]:
            action: dict[str, Any] = {
                "action": "http",
                "label": label,
                "url": reply_url,
                "method": "POST",
                "body": f"{word} {ask.id}",
                "clear": True,
            }
            if self.reply_token:
                action["headers"] = {"Authorization": f"Bearer {self.reply_token}"}
            return action

        payload = {
            "topic": self.topic,
            "title": ask.title,
            "message": ask.body,
            "priority": 4,
            "tags": ["lock"],
            "actions": [button("Yes", "yes"), button("No", "no")],
        }
        try:
            status, _ = self._http(
                "POST", self.server, {**self._headers(), "Content-Type": "application/json"},
                json.dumps(payload).encode(),
            )
        except OSError:
            return False
        return 200 <= status < 300

    def _poll(self, ask: Ask, since: int) -> Answer | None:
        url = f"{self.server}/{urllib.parse.quote(self.reply_topic)}/json?poll=1&since={since}"
        try:
            status, body = self._http("GET", url, self._headers(), None)
        except OSError:
            return None  # a failed poll is just a poll with no answer yet
        if status != 200:
            return None
        for line in body.decode("utf-8", "replace").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict) or event.get("event") != "message":
                continue
            message = str(event.get("message", "")).strip()
            # Only an exact reply to this question counts.
            if message == f"yes {ask.id}":
                return Answer.YES
            if message == f"no {ask.id}":
                return Answer.NO
        return None
