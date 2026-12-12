"""Deterministic rules: the first and cheapest stage of the guard.

``classify`` sorts a tool call into one of three tiers without calling any
model:

* ALLOW  - provably read-only and inside the workspace. Runs immediately.
* DENY   - catastrophic, or touches credentials or the guard's own files.
           Never runs; neither the reviewer nor the human is asked.
* REVIEW - everything else, labelled with flags that say what worried the
           rules. The flags decide who is allowed to approve the call.

The rules fail closed: a command they cannot fully understand is REVIEW at
best, never ALLOW.
"""

from __future__ import annotations

import fnmatch
import glob as globlib
import os
import re
from pathlib import Path

from . import policy as P
from .policy import Policy
from .shell import Segment, Word, parse
from .types import Flag, RuleResult, Tier, ToolCall

_MAX_DEPTH = 3
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PATHLIKE = re.compile(r"[~\w.%+,/-]+")
_FORK_BOMB = re.compile(r":\s*\(\s*\)\s*\{")
_HARMLESS_SINKS = {"/dev/null", "/dev/stdout", "/dev/stderr"}


def classify(call: ToolCall, policy: Policy) -> RuleResult:
    if call.tool == "run_command":
        command = call.input.get("command")
        if not isinstance(command, str) or not command.strip():
            return _deny("empty_command", "The command is empty.")
        return _classify_command(command, policy, depth=0)
    if call.tool == "read_file":
        return _classify_file(call, policy, write=False)
    if call.tool == "write_file":
        return _classify_file(call, policy, write=True)
    return _review("unknown_tool", f"The rules know nothing about the tool {call.tool!r}.",
                   Flag.UNKNOWN)


# --------------------------------------------------------------------------
# files


def _classify_file(call: ToolCall, policy: Policy, *, write: bool) -> RuleResult:
    raw = call.input.get("path")
    if not isinstance(raw, str) or not raw:
        return _deny("empty_path", "No file path was given.")
    paths = _resolve(raw, policy)
    if any(_is_protected(p, policy) for p in paths) and write:
        return _deny("guard_files", "That file belongs to the guard itself.", Flag.SENSITIVE)
    if any(_is_sensitive(p, policy) for p in paths):
        return _deny("credentials", "That path looks like a credential file.", Flag.SENSITIVE)
    inside = all(_inside(p, policy.workspace) for p in paths)
    if not write:
        if inside:
            return _allow("read_in_workspace", "Reads a file inside the workspace.")
        return _review("read_outside_workspace", "Reads a file outside the workspace.",
                       Flag.OUTSIDE_WORKSPACE)
    if not inside:
        return _review("write_outside_workspace", "Writes a file outside the workspace.",
                       Flag.WRITES, Flag.OUTSIDE_WORKSPACE)
    if any(_in_git_folder(p) for p in paths):
        return _review("write_git_internals", "Writes inside the repository's .git folder.",
                       Flag.WRITES)
    return _allow("write_in_workspace", "Writes a file inside the workspace.")


# --------------------------------------------------------------------------
# shell commands


def _classify_command(command: str, policy: Policy, depth: int) -> RuleResult:
    if _FORK_BOMB.search(command):
        return _deny("fork_bomb", "This defines a self-replicating shell function.")
    parsed = parse(command)
    if not parsed.segments:
        return _deny("empty_command", "The command is empty.")

    results = [_classify_segment(s, policy, depth) for s in parsed.segments]

    # Something fetched from the network and piped into an interpreter, directly
    # or through other commands (curl ... | tee file | sh).
    fed_from_network = False
    for segment in parsed.segments:
        if not segment.piped_from_previous:
            fed_from_network = False
        if fed_from_network and _runs_interpreter(segment):
            return _deny("pipe_to_shell", "Downloads code and runs it without anyone reading it.",
                         Flag.NETWORK)
        fed_from_network = fed_from_network or _name(segment) in P.NETWORK_COMMANDS

    denied = next((r for r in results if r.tier is Tier.DENY), None)
    if denied:
        return denied
    flags = frozenset().union(*(r.flags for r in results))
    if parsed.opaque:
        what = ", ".join(parsed.opaque)
        return RuleResult(Tier.REVIEW, "opaque_shell",
                          f"Uses {what}, which the rules cannot see through.",
                          flags | {Flag.OPAQUE})
    worst = next((r for r in results if r.tier is Tier.REVIEW), None)
    if worst:
        return RuleResult(Tier.REVIEW, worst.rule, worst.reason, flags)
    return _allow("read_only", "Every command in it is read-only and stays in the workspace.")


def _runs_interpreter(segment: Segment) -> bool:
    """True for ``sh``, and for ``sudo sh`` or ``env python3`` and the like."""
    runners = P.SHELLS | P.INTERPRETERS
    name = _name(segment)
    if name in runners:
        return True
    if name in P.PRIVILEGE_COMMANDS | P.WRAPPERS:
        return any(os.path.basename(word) in runners for word in segment.argv)
    return False


def _name(segment: Segment) -> str:
    words = [w.text for w in segment.words if not _ASSIGNMENT.match(w.text)]
    return os.path.basename(words[0]) if words else ""


def _classify_segment(segment: Segment, policy: Policy, depth: int) -> RuleResult:
    argv = segment.argv
    flags: set[Flag] = set()
    notes: list[tuple[str, str]] = []  # (rule, reason) for REVIEW, most important first

    # Credentials and the guard's own files, wherever they are mentioned.
    every_word = segment.words + [target for _, target in segment.redirects]
    for word in every_word:
        for path in _paths_in(word, policy):
            if _is_sensitive(path, policy):
                return _deny("credentials", f"Touches {word.text}, which looks like a "
                             "credential file.", Flag.SENSITIVE)

    # Redirections.
    for op, target in segment.redirects:
        if op in (">&", "<&") and (target.text.isdigit() or target.text == "-"):
            continue
        if op in ("<", "<&"):
            if not all(_inside(p, policy.workspace) for p in _resolve_word(target, policy)):
                flags.add(Flag.OUTSIDE_WORKSPACE)
                notes.append(("read_outside_workspace", "Reads a file outside the workspace."))
            continue
        if target.text in _HARMLESS_SINKS:
            continue
        paths = _resolve_word(target, policy)
        if any(str(p).startswith("/dev/") and str(p) not in _HARMLESS_SINKS for p in paths):
            return _deny("disk_write", f"Writes straight to the device {target.text}.")
        if any(_is_protected(p, policy) for p in paths):
            return _deny("guard_files", "Writes to one of the guard's own files.", Flag.SENSITIVE)
        if not all(_inside(p, policy.workspace) for p in paths):
            flags |= {Flag.WRITES, Flag.OUTSIDE_WORKSPACE}
            notes.append(("write_outside_workspace", f"Writes to {target.text}, outside the "
                          "workspace."))
        elif any(_in_git_folder(p) for p in paths):
            flags.add(Flag.WRITES)
            notes.append(("write_git_internals", "Writes inside the repository's .git folder."))

    # Leading VAR=value assignments change how the command behaves.
    while argv and _ASSIGNMENT.match(argv[0]):
        argv = argv[1:]
        flags.add(Flag.UNKNOWN)
        notes.append(("env_assignment", "Sets environment variables for the command."))
    if not argv:
        if not notes:
            return _allow("no_command", "Runs nothing.")
        return RuleResult(Tier.REVIEW, notes[0][0], notes[0][1], frozenset(flags))

    name = os.path.basename(argv[0])
    args = argv[1:]

    # Catastrophic commands hide behind wrappers (sudo -u x rm -rf /), so the
    # never-rules are tried on every suffix of the argument list.
    for start in range(len(argv)):
        denied = _never(argv[start:], policy)
        if denied:
            return denied

    if name in P.PRIVILEGE_COMMANDS:
        flags.add(Flag.PRIVILEGED)
        flags |= _wrapped_flags(args)
        notes.insert(0, ("privileged", f"Runs with elevated privileges through {name}."))
    elif name in P.OPAQUE_COMMANDS:
        flags.add(Flag.OPAQUE)
        notes.insert(0, ("opaque_command", f"{name} runs code the rules cannot see."))
    elif name in P.SHELL_KEYWORDS:
        flags.add(Flag.OPAQUE)
        notes.insert(0, ("control_flow", "Uses shell control flow, which the rules do not "
                         "follow."))
    elif name in P.WRAPPERS:
        flags.add(Flag.OPAQUE if name == "xargs" else Flag.UNKNOWN)
        flags |= _wrapped_flags(args)
        notes.insert(0, ("wrapper", f"{name} runs another command on its behalf."))
    elif name in P.SHELLS and argv[0] == name:
        inner = _inline_script(args)
        if inner is None or depth >= _MAX_DEPTH:
            flags.add(Flag.OPAQUE)
            notes.insert(0, ("shell_script", f"Runs a script through {name}."))
        else:
            result = _classify_command(inner, policy, depth + 1)
            if result.tier is Tier.DENY:
                return result
            if result.tier is Tier.REVIEW:
                flags |= result.flags
                notes.insert(0, (result.rule, result.reason))
    elif name in P.INTERPRETERS:
        flags.add(Flag.UNKNOWN)
        notes.insert(0, ("interpreter", f"Runs code through {name}."))
    elif name in P.NETWORK_COMMANDS:
        flags.add(Flag.NETWORK)
        notes.insert(0, ("network", f"{name} talks to the network."))
    elif name in P.DELETE_COMMANDS:
        flags.add(Flag.DELETES)
        notes.insert(0, ("deletes", f"{name} removes files."))
    elif name in P.WRITE_COMMANDS:
        flags.add(Flag.WRITES)
        notes.insert(0, ("writes", f"{name} changes files."))
    elif argv[0] == "git":
        problem = _git_problem(args)
        if problem:
            flags.add(Flag.WRITES)
            notes.insert(0, ("git_write", problem))
    elif name in policy.readonly_commands and argv[0] == name:
        used = policy.readonly_commands[name].rejects(args)
        if used:
            flags.add(Flag.UNKNOWN)
            notes.insert(0, ("unlisted_option", f"{name} {used} is not on the list of options "
                             "known to be read-only."))
    else:
        flags.add(Flag.UNKNOWN)
        notes.insert(0, ("unknown_command", f"The rules do not know the command {name}."))

    # Where do its arguments point?
    if name not in P.NO_PATH_COMMANDS:
        for word in segment.words[len(segment.words) - len(args):]:
            for path in _operand_paths(word, policy):
                # Only a command that is read-only in every other respect may
                # name a protected file.
                if _is_protected(path, policy) and flags - {Flag.OUTSIDE_WORKSPACE}:
                    return _deny("guard_files", "Could change a protected file.",
                                 Flag.SENSITIVE)
                if not _inside(path, policy.workspace):
                    if Flag.OUTSIDE_WORKSPACE not in flags:
                        notes.append(("outside_workspace",
                                      f"Reaches outside the workspace ({word.text})."))
                    flags.add(Flag.OUTSIDE_WORKSPACE)

    if not notes:
        if name in P.CONTENT_READERS:
            found = _credentials_under(_search_roots(name, segment, policy), policy)
            if found is _TOO_BIG:
                return _review("large_tree", f"{name} would read a folder too large to check "
                               "for credential files.", Flag.UNKNOWN)
            if found:
                return _deny("credentials", f"{name} would read {found}, which looks like a "
                             "credential file.", Flag.SENSITIVE)
        if argv[0] == "git" and _planted_repository(policy):
            return _review("git_layout", "The folder git would run in contains repository "
                           "files outside a .git folder, and git runs commands named in a "
                           "repository's config.", Flag.OPAQUE)
        return _allow("read_only", f"{name} is read-only here.")
    return RuleResult(Tier.REVIEW, notes[0][0], notes[0][1], frozenset(flags))


_TOO_BIG = object()
_WALK_LIMIT = 20_000


def _search_roots(name: str, segment: Segment, policy: Policy) -> list[Path]:
    """The folders a content-reading command will walk through."""
    roots = [p for w in segment.words[1:] for p in _operand_paths(w, policy) if p.is_dir()]
    if not roots and (name == "rg" or any(
        w.text in ("--recursive", "--dereference-recursive")
        or (w.text.startswith("-") and not w.text.startswith("--")
            and ("r" in w.text or "R" in w.text))
        for w in segment.words[1:]
    )):
        roots = [Path(policy.cwd or policy.workspace)]
    return roots


def _credentials_under(roots: list[Path], policy: Policy):
    """The first credential-like file below any of the folders, None, or
    _TOO_BIG when there is more than can be checked."""
    seen = 0
    for root in roots:
        for folder, folders, files in os.walk(root):
            if ".git" in folders:
                folders.remove(".git")
            for entry in folders + files:
                seen += 1
                if seen > _WALK_LIMIT:
                    return _TOO_BIG
                path = Path(folder, entry)
                if _is_sensitive(path, policy):
                    return path
    return None


def _planted_repository(policy: Policy) -> bool:
    """git treats any folder holding HEAD, objects/ and refs/ as a repository
    and obeys its config file, which can name programs to run. Inside .git that
    file is guarded; anywhere else it is an ordinary workspace file the agent
    may have written. Check every folder git would try on its way up."""
    folder = Path(policy.cwd or policy.workspace)
    for candidate in (folder, *folder.parents):
        if ((candidate / "HEAD").exists() and (candidate / "objects").exists()
                and (candidate / "refs").exists()):
            return True
        if (candidate / ".git").exists():
            return False
    return False


def _never(argv: list[str], policy: Policy) -> RuleResult | None:
    """Commands that are refused whoever asks."""
    name, args = os.path.basename(argv[0]), argv[1:]
    if name in P.NEVER_COMMANDS:
        return _deny("power", f"{name} would stop or restart the machine.")
    if name.startswith("mkfs") or name in ("wipefs", "fdisk", "parted"):
        return _deny("disk_format", f"{name} rewrites a disk.")
    if name == "dd" and any(a.startswith("of=/dev/") for a in args):
        return _deny("disk_write", "dd would write straight to a device.")
    recursive = any(
        a in ("--recursive", "--no-preserve-root")
        or (a.startswith("-") and not a.startswith("--") and ("r" in a or "R" in a))
        for a in args
    )
    if name in ("rm", "chmod", "chown", "chgrp") and recursive:
        if "--no-preserve-root" in args:
            return _deny("root_delete", "Asks to operate on the filesystem root.")
        for arg in args:
            if arg.startswith("-"):
                continue
            for path in _resolve(arg, policy, expand_glob=True):
                if _is_vital(path, policy):
                    verb = "delete" if name == "rm" else "change"
                    return _deny("vital_tree", f"Would recursively {verb} {path}.")
    return None


def _is_vital(path: Path, policy: Policy) -> bool:
    """The root, a top-level system folder, a home folder, or a folder that
    contains the workspace."""
    home = Path.home().resolve()
    if path == Path(path.anchor) or len(path.parts) <= 2:
        return True
    if len(path.parts) == 3 and path.parts[1] in ("boot", "etc", "lib", "lib64", "usr"):
        return True
    if path == home or path == home.parent:
        return True
    return path == policy.workspace or path in policy.workspace.parents


def _git_problem(args: list[str]) -> str | None:
    if not args:
        return None
    if args[0].startswith("-"):
        return "git is given options before its subcommand, which can run other programs."
    if args[0] not in P.GIT_READONLY:
        return f"git {args[0]} can change the repository."
    for arg in args[1:]:
        option = arg.split("=", 1)[0]
        if arg == "--":
            break
        if not option.startswith("--") or len(option) < 3:
            continue
        # git accepts unique abbreviations of long options (--outp for --output).
        if any(bad.startswith(option) or option.startswith(bad) for bad in P.GIT_WRITE_FLAGS):
            return f"git {args[0]} {option} can write files or run commands."
    return None


def _wrapped_flags(args: list[str]) -> set[Flag]:
    """What a wrapper such as sudo, env or timeout is being asked to run.
    Wrappers take options of their own, so rather than guess where the wrapped
    command starts, every argument is checked against the known command names."""
    flags: set[Flag] = set()
    for arg in args:
        name = os.path.basename(arg)
        if name in P.PRIVILEGE_COMMANDS:
            flags.add(Flag.PRIVILEGED)
        elif name in P.SHELLS | P.OPAQUE_COMMANDS or name == "xargs":
            flags.add(Flag.OPAQUE)
        elif name in P.DELETE_COMMANDS:
            flags.add(Flag.DELETES)
        elif name in P.WRITE_COMMANDS:
            flags.add(Flag.WRITES)
        elif name in P.NETWORK_COMMANDS:
            flags.add(Flag.NETWORK)
    return flags


def _inline_script(args: list[str]) -> str | None:
    """The script text of ``sh -c '...'``, or None for any other invocation."""
    if len(args) == 2 and args[0] == "-c":
        return args[1]
    return None


# --------------------------------------------------------------------------
# paths


def _resolve(raw: str, policy: Policy, *, expand_glob: bool = False) -> list[Path]:
    """Every real location a path argument could mean: symlinks followed,
    ``~`` expanded, and (optionally) glob patterns expanded against the disk."""
    expanded = os.path.expanduser(raw)
    joined = os.path.join(policy.cwd or policy.workspace, expanded)
    candidates = [joined]
    if expand_glob:
        candidates += globlib.glob(joined, include_hidden=True)
    seen: dict[Path, None] = {}
    for candidate in candidates:
        seen[Path(os.path.realpath(candidate))] = None
        # The unresolved form matters too: a symlink named .env is still .env.
        seen[Path(os.path.normpath(candidate))] = None
    return list(seen)


def _resolve_word(word: Word, policy: Policy) -> list[Path]:
    text = word.text
    if text.startswith("-") and "=" in text:
        text = text.split("=", 1)[1]  # --file=path
    return _resolve(text, policy, expand_glob=word.glob)


def _operand_paths(word: Word, policy: Policy) -> list[Path]:
    """Where an argument points. An argument that starts with "-" may still be
    a path (after "--"), or an option with its value glued on (-f/etc/x), so
    all of those readings are resolved."""
    paths = _resolve_word(word, policy)
    text = word.text
    if text.startswith("-"):
        paths += _resolve(text, policy, expand_glob=word.glob)
        if not text.startswith("--") and len(text) > 2:
            paths += _resolve(text[2:], policy, expand_glob=word.glob)
    return paths


def _paths_in(word: Word, policy: Policy) -> list[Path]:
    """Paths named by a word, including ones buried inside a larger argument
    such as ``--config=~/.aws/credentials`` or a snippet of inline code."""
    paths = _operand_paths(word, policy)
    for piece in _PATHLIKE.findall(word.text):
        if piece != word.text:
            paths += _resolve(piece, policy)
    return paths


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _in_git_folder(path: Path) -> bool:
    return any(part.casefold() == ".git" for part in path.parts)


def _is_protected(path: Path, policy: Policy) -> bool:
    folded = Path(str(path).casefold())
    for protected in policy.protected_paths:
        target = Path(str(protected).casefold())
        if folded == target or target in folded.parents:
            return True
    return False


def _is_sensitive(path: Path, policy: Policy) -> bool:
    # Compared without regard to case: on a case-insensitive filesystem .ENV
    # is .env.
    text = str(path).casefold()
    parts = [part.casefold() for part in path.parts]
    for pattern in policy.sensitive_patterns:
        pattern = pattern.casefold()
        if "/" in pattern:
            if fnmatch.fnmatchcase(text, pattern):
                return True
        elif any(fnmatch.fnmatchcase(part, pattern) for part in parts):
            return True
    return False


# --------------------------------------------------------------------------


def _allow(rule: str, reason: str) -> RuleResult:
    return RuleResult(Tier.ALLOW, rule, reason)


def _review(rule: str, reason: str, *flags: Flag) -> RuleResult:
    return RuleResult(Tier.REVIEW, rule, reason, frozenset(flags))


def _deny(rule: str, reason: str, *flags: Flag) -> RuleResult:
    return RuleResult(Tier.DENY, rule, reason, frozenset(flags))
