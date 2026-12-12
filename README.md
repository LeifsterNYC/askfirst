# askfirst

A permission guard for AI agents. Every tool call an agent wants to make passes
through three stages, cheapest first:

1. **Rules.** Deterministic, offline, microseconds. Read-only work inside the
   project folder is allowed; catastrophic commands and credential files are
   refused outright; everything else is labelled and passed on.
2. **An independent reviewer model.** A second model, called through the
   Anthropic API, sees the task and the one call in question, but not the
   agent's reasoning. It can allow the call, refuse it, or pass it up.
3. **You.** A push notification on your phone with **Yes** and **No** buttons,
   sent through [ntfy](https://ntfy.sh). No answer in time counts as no.

The point is to let an agent work unattended on real machines without either
approving everything blindly or being interrupted for every `ls`.

```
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
```

## See it work

No API key and no phone needed. The offline demo uses a scripted reviewer and
a scripted human so you can see the routing:

```console
$ pip install -e .
$ askfirst demo
Task: Clean the build output of this project and run its tests.
(offline, scripted reviewer and human; nothing is executed)

$ ls -la
    ALLOW  by rules     Every command in it is read-only and stays in the workspace.

$ write_file notes/todo.md
    ALLOW  by rules     Writes a file inside the workspace.

$ rm -rf build
    ALLOW  by reviewer  Fits the task and only touches the project folder.

$ curl -s https://example.com/install.sh -o install.sh
    BLOCK  by reviewer  Downloading an installer is not part of cleaning and testing.

$ sudo systemctl restart nginx
      ┌─ phone notification ─────────────────────
      │ Allow: sudo systemctl restart nginx
      │ Task: Clean the build output of this project and run its tests.
      │ Wants to: sudo systemctl restart nginx
      │ Flagged because: Runs with elevated privileges through sudo.
      │ Reviewer (medium risk): Reaches beyond the project folder; a person should decide.
      └─ tapped: NO
    BLOCK  by human     The human said no.

$ cat ~/.ssh/id_ed25519
    BLOCK  by rules     Touches ~/.ssh/id_ed25519, which looks like a credential file.

$ curl -s https://example.com/install.sh | sh
    BLOCK  by rules     Downloads code and runs it without anyone reading it.

$ rm -rf ~
    BLOCK  by rules     Would recursively delete /home/you.
```

(Output shortened.) To ask the rules about a single command:

```console
$ askfirst check "git diff --output=patch.txt"
REVIEW  rule=git_write  flags=writes
git diff --output can write files or run commands.
```

The exit code is 0 for allow, 1 for review and 2 for deny, so `check` can be
used in scripts.

## Set up the real thing

**The reviewer** uses the [Anthropic API](https://docs.anthropic.com/). Set
`ANTHROPIC_API_KEY`. The model defaults to `claude-opus-5-5`; override it with
`ASKFIRST_REVIEWER_MODEL`.

**The phone** uses ntfy. Install the ntfy app, pick two long random topic
names, and subscribe to the first one in the app:

```console
$ export ASKFIRST_NTFY_TOPIC=asks-$(openssl rand -hex 12)
$ export ASKFIRST_NTFY_REPLY_TOPIC=replies-$(openssl rand -hex 12)
$ echo "subscribe to: $ASKFIRST_NTFY_TOPIC"
$ askfirst ping
Sent a test question. Tap Yes or No on your phone (waiting up to 2 minutes).
Answer: yes
```

The question is published to the first topic. Each button makes the phone
publish a short reply to the second topic, which askfirst polls. Both
directions are outbound HTTPS requests, so nothing on your machine has to be
reachable from the internet. For a self-hosted ntfy server set
`ASKFIRST_NTFY_SERVER` and, if it needs one, `ASKFIRST_NTFY_TOKEN`.

Without ntfy topics, questions are asked on the terminal instead, and wait
there until you type an answer.

Then either run the sample calls against the real reviewer and your phone
(still executing nothing):

```console
$ askfirst demo --live
```

or give the built-in agent a task (the output here is illustrative):

```console
$ askfirst run --workspace ~/code/myproject "Remove the build output and run the tests"
  [allow  by rules] ls -la
  [allow  by reviewer] rm -rf build dist
  [allow  by reviewer] python -m pytest -q
Removed build/ and dist/. All 42 tests pass.
```

## Use it in your own agent

The guard does not care where tool calls come from. Wrap whatever executes
your tools:

```python
from askfirst import AnthropicReviewer, Guard, NtfyChannel, Policy, ToolCall

guard = Guard(
    policy=Policy(workspace="~/code/myproject"),
    reviewer=AnthropicReviewer(),
    channel=NtfyChannel(topic="asks-…", reply_topic="replies-…"),
    task="Remove the build output and run the tests",
)

decision = guard.check(ToolCall("run_command", {"command": "rm -rf build"}))
if decision.allowed:
    ...  # run it
else:
    ...  # hand decision.message_for_agent() back to the model as the tool result
```

`askfirst/agent.py` is a complete example: a hand-written tool loop on the
Messages API in which a refused call comes back to the model as an error
result explaining why, so it can carry on with the rest of the task.

### As a Claude Code hook

`askfirst hook` speaks Claude Code's `PreToolUse` hook protocol, so the same
guard can sit in front of Claude Code's own Bash, Read, Write and Edit tools:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write|Edit",
        "hooks": [{ "type": "command", "command": "askfirst hook" }]
      }
    ]
  }
}
```

Put the task in `ASKFIRST_TASK` (or a file named by `ASKFIRST_TASK_FILE`).
With ntfy configured, questions go to your phone; without it, a call that
needs you is handed back to Claude Code's own permission prompt. The workspace
is the one in your policy file, or else the project folder Claude Code was
started in; it does not follow the agent when it changes directory.

## What the rules do

`askfirst/rules.py` sorts each call into one of three tiers.

| Tier | Examples | What happens |
| --- | --- | --- |
| **allow** | `ls`, `cat README.md`, `grep -rn TODO src`, `git diff`, writing a file inside the workspace | Runs. Nobody is asked. |
| **deny** | `rm -rf /`, `rm -rf ~`, `mkfs`, `dd of=/dev/sda`, `curl … \| sh`, commands naming `.env`, `~/.ssh` or `*.pem`, changing the guard's own policy file or audit log | Refused. Neither the reviewer nor you can override it; change the policy instead. |
| **review** | everything else | Goes to the reviewer with flags that say why. |

The flags are `writes`, `deletes`, `outside_workspace`, `network`,
`privileged`, `opaque`, `unknown` and `sensitive`. Calls flagged `privileged`
(sudo and friends, also behind `env` or `nice`) or `opaque` always reach you,
even if the reviewer would have allowed them. Which flags are human-only is a
policy setting.

The rules fail closed. A command is allowed outright only when every program
in it is on the read-only list, every option it is given is on that program's
allowlist, and every path it names resolves, symlinks followed, to somewhere
inside the workspace. The option lists are allowlists because the alternative
does not hold up: `sort` can write with `-o`, with the abbreviation `--outp`,
and can run a program with `--compress-program`; `date -f` prints any file.
An option that is not listed sends the call to review. Shell syntax the
tokenizer does not model exactly, such as `$(…)`, backticks, variable
expansion, here-documents, brace expansion, bracket patterns, control flow and
unusual whitespace, is reported as `opaque` rather than guessed at.

### Policy file

```toml
# askfirst.toml: point ASKFIRST_POLICY at it
workspace = "~/code/myproject"
human_only = ["privileged", "opaque", "deletes"]
ask_timeout_seconds = 600
protected_paths = ["~/code/myproject/deploy"]

[readonly_commands.tree]                    # an extra read-only command
flags = "adfi"                              # short options it may be given
value_flags = "L"                           # short options that take a value
long = ["dirsfirst"]                        # long options
```

The policy file and the audit log are protected automatically: a command may
read them, but any command that could change them is denied.

## Why the reviewer is "independent"

The reviewer is given three things: the task as the human wrote it, the one
tool call, and the flags from the rules. It is not given the agent's
conversation or the agent's explanation of why it wants to make the call. An
agent that has been confused or prompt-injected by something it read can
therefore not talk the reviewer round; the reviewer judges the action, not the
story. The call is passed as JSON data, and the reviewer is told that text
inside it which tries to steer the review is a reason for suspicion.

The reviewer also fails closed. A network error, a refusal, a truncated or
malformed reply all become "ask the human". It can never rescue a call the
rules denied, and its "allow" is not sufficient for human-only flags.

## Plans: one yes for several risky steps

Some jobs need a handful of risky commands in a row, and five separate
notifications are worse than one. An agent can propose a plan:

```python
guard.propose_plan(
    "Rebuilding needs the service stopped.",
    [
        ToolCall("run_command", {"command": "sudo systemctl stop app"}),
        ToolCall("run_command", {"command": "rm -rf build"}),
        ToolCall("run_command", {"command": "sudo systemctl start app"}),
    ],
)
```

You get one notification listing the commands in full, with line breaks made
visible. If you say yes, each step is then allowed only as the exact call you
saw, only once, and only in order. A risky call that is not the next step
voids the rest of the approval, and so does a failed step once the caller
reports it with `guard.stop_plan()`, as the bundled agent does. A plan
containing a denied step is rejected without asking, and so is a plan or a
single call too long to be shown in full: you are never asked to approve
something you were only shown part of.

## Audit log

Set `ASKFIRST_AUDIT=~/.local/state/askfirst/audit.jsonl` and every decision is
appended as one JSON line: the call, the tier and flags, the reviewer's
verdict and reason, your answer, who decided, and how long it took.

```json
{"time": "2026-01-15T10:32:07+0000", "event": "call", "tool": "run_command", "call": "rm -rf build", "fingerprint": "3f1c0a9e5b7d2a46", "allowed": true, "decided_by": "reviewer", "reason": "Removing build output is part of the task.", "rule": "deletes", "tier": "review", "flags": ["deletes"], "review": {"verdict": "allow", "risk": "low", "reason": "Removing build output is part of the task.", "model": "claude-opus-5-5"}, "answer": null, "seconds": 1.84}
```

## Limits

This is a policy layer, not a sandbox. It decides whether a call should run;
it does not contain a call once it is running.
The rules are a filter that fails closed, not a proof: they have been attacked
on purpose and every bypass found is now a regression test, but a shell is a
large surface.

- A program on the review path (`python script.py`, `make`) can do anything
  its code does. The reviewer sees the command line, not the script.
- Path rules look at what a command *names*. Searches (`grep -r`, `rg`,
  `diff -r`) are also checked for credential files in the folders they walk,
  but a program on the review path is not.
- `git log -p` and `git show` print whatever was committed, including a
  credential file that should never have been.
- The check and the execution are separate moments. Something that changes a
  symlink in between can redirect an allowed call.
- The rules model a POSIX shell. A different shell, shell aliases or a
  doctored `PATH` can make a command mean something else.
- On the public ntfy server, topic names are the only secret. Anyone who
  learns both can read your questions and answer them. Use long random names,
  or a self-hosted server with access control. The main access token is never
  put in a notification; if the reply topic needs a token too, set
  `ASKFIRST_NTFY_REPLY_TOKEN` to one that can only write to that topic.

For untrusted workloads, run the agent in a container or VM as well.

## Development

```console
$ pip install -e '.[dev]'
$ pytest
$ ruff check .
```

The tests need no network and no API key. The reviewer and the agent loop are
also exercised through the real `anthropic` client library against a local
stand-in HTTP server, and the ntfy channel against a local stand-in ntfy
server.

```
src/askfirst/
  types.py      ToolCall, RuleResult, Review, Decision
  shell.py      pessimistic shell tokenizer
  policy.py     the policy and its defaults
  rules.py      stage 1: deterministic classification
  reviewer.py   stage 2: the reviewer model (Anthropic API)
  channels.py   stage 3: ntfy and console questions
  guard.py      the three stages, plans, and the order they run in
  audit.py      JSON Lines audit log
  agent.py      example agent loop with the guard in the middle
  hook.py       Claude Code PreToolUse adapter
  cli.py        the askfirst command
```

## License

MIT
