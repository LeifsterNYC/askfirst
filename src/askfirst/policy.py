"""The policy: plain data that the rules read.

Defaults are deliberately small. A command is only ever allowed outright when
it is on the read-only list *and* every option it is given is on that
command's allowlist; everything the policy does not know about goes to review.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

from .types import Flag


@dataclass(frozen=True)
class FlagSpec:
    """The options a read-only command may be given.

    This is an allowlist. Options a command accepts but that are not listed
    here (``sort -o``, ``date -f``, ``find -delete``, ...) send the call to
    review, as does any abbreviated or unknown long option.
    """

    flags: str = ""  # short options that take no value: "-l", "-la"
    value_flags: str = ""  # short options that take a value: "-n 5", "-n5"
    long: tuple[str, ...] = ()  # long options, without the leading "--"
    exact: tuple[str, ...] = ()  # if set, the only "-words" allowed (find primaries)
    any: bool = False  # every option is harmless (echo)

    def rejects(self, args: list[str]) -> str | None:
        """The first argument that is not on the allowlist, or None."""
        if self.any:
            return None
        if self.exact:
            # find-style: every "-word" anywhere must be a known primary, and
            # "--" does not end them.
            return next((a for a in args if a.startswith("-") and a not in self.exact), None)
        # Every argument that starts with "-" is held to the allowlist, even
        # after "--": in "grep -e -- --other" the "--" is the value of -e and
        # the option after it is live. Working out which reading applies would
        # mean knowing every option's arity, so the stricter one is used.
        for arg in args:
            if not arg.startswith("-") or arg in ("-", "--"):
                continue
            if arg.startswith("--"):
                if arg[2:].split("=", 1)[0] not in self.long:
                    return arg
                continue
            for letter in arg[1:]:
                if letter in self.value_flags:
                    break  # the rest of the argument is this option's value
                if letter not in self.flags and not letter.isdigit():
                    return arg
        return None


_FIND_PRIMARIES = (
    "-H", "-L", "-P", "-a", "-and", "-o", "-or", "-not", "-depth", "-empty", "-follow",
    "-group", "-iname", "-ipath", "-iregex", "-maxdepth", "-mindepth", "-mmin", "-mtime",
    "-name", "-newer", "-path", "-perm", "-print", "-print0", "-prune", "-regex", "-size",
    "-type", "-user", "-xdev",
)

READONLY_COMMANDS: dict[str, FlagSpec] = {
    "cat": FlagSpec("AbeEnstTuv", long=("number", "number-nonblank", "show-all", "show-ends",
                                        "show-tabs", "squeeze-blank")),
    "cut": FlagSpec("nsz", "bcdf", ("bytes", "characters", "complement", "delimiter", "fields",
                                    "only-delimited", "output-delimiter")),
    "date": FlagSpec("uRI", "d", ("date", "iso-8601", "rfc-3339", "rfc-email", "universal",
                                  "utc")),
    "df": FlagSpec("ahHiklPT", long=("all", "human-readable", "inodes", "total")),
    "diff": FlagSpec("abBcEiNqrstuwy", "CIUx", ("brief", "color", "ignore-all-space",
                                               "ignore-case", "ignore-space-change", "new-file",
                                               "recursive", "side-by-side", "unified")),
    "du": FlagSpec("abchHkLmsSx", "d", ("all", "apparent-size", "human-readable", "max-depth",
                                       "summarize", "total")),
    "echo": FlagSpec(any=True),
    "file": FlagSpec("bhikL", long=("brief", "dereference", "mime", "mime-type")),
    "find": FlagSpec(exact=_FIND_PRIMARIES),
    "grep": FlagSpec("abcEFGHhIiLlnoPqRrsUvwxZz", "ABCem", (
        "after-context", "before-context", "binary-files", "color", "colour", "context", "count",
        "exclude", "exclude-dir", "extended-regexp", "files-with-matches",
        "files-without-match", "fixed-strings", "ignore-case", "include", "invert-match",
        "line-number", "line-regexp", "max-count", "no-filename", "no-messages", "null",
        "only-matching", "perl-regexp", "quiet", "recursive", "regexp", "text", "with-filename",
        "word-regexp")),
    "head": FlagSpec("qvz", "cn", ("bytes", "lines", "quiet", "verbose")),
    "id": FlagSpec("gGnruz"),
    "ls": FlagSpec("1aAbBcCdFgGhHiklLmnNopqQrRsStuUvxXZ", long=(
        "all", "almost-all", "classify", "color", "directory", "full-time",
        "group-directories-first", "human-readable", "inode", "numeric-uid-gid", "recursive",
        "reverse", "size", "sort", "time", "time-style")),
    "printf": FlagSpec(),  # bash's "printf -v NAME" assigns a variable
    "pwd": FlagSpec("LP"),
    "rg": FlagSpec("ciFHhIilLnNoSsUvwx0", "ABCegjmMtT", (
        "after-context", "before-context", "case-sensitive", "color", "context", "count",
        "files", "files-with-matches", "files-without-match", "fixed-strings", "glob",
        "heading", "hidden", "iglob", "ignore-case", "invert-match", "line-number",
        "max-count", "max-depth", "no-heading", "no-ignore", "no-line-number", "only-matching",
        "smart-case", "type", "type-not", "word-regexp")),
    "sort": FlagSpec("bcCdfghiMnRrsuVz", "kt", (
        "check", "field-separator", "general-numeric-sort", "human-numeric-sort", "ignore-case",
        "key", "numeric-sort", "reverse", "stable", "unique", "version-sort")),
    "stat": FlagSpec("fLt", "c", ("dereference", "file-system", "format", "printf", "terse")),
    "tail": FlagSpec("qvz", "cn", ("bytes", "lines", "quiet", "verbose")),
    "tr": FlagSpec("cCdst", long=("complement", "delete", "squeeze-repeats", "truncate-set1")),
    "uname": FlagSpec("aimnoprsv", long=("all",)),
    "wc": FlagSpec("clLmw", long=("bytes", "chars", "lines", "max-line-length", "words")),
    "which": FlagSpec("a"),
    "whoami": FlagSpec(),
}

# Commands whose arguments are text rather than file paths, so "outside the
# workspace" does not apply to them.
NO_PATH_COMMANDS = frozenset(
    {"date", "echo", "id", "printf", "pwd", "tr", "uname", "which", "whoami"}
)

GIT_READONLY = frozenset({"blame", "diff", "log", "ls-files", "rev-parse", "show", "status"})
# Long options that make a read-only git subcommand write files or run programs. git
# accepts unique abbreviations, so these are matched as prefixes in both directions.
GIT_WRITE_FLAGS = ("--output", "--ext-diff", "--textconv", "--exec", "--upload-pack",
                   "--open-files-in-pager", "--no-index")

# Read-only commands that print file contents and walk into folders.
CONTENT_READERS = frozenset({"diff", "grep", "rg"})

SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
INTERPRETERS = frozenset({"python", "python3", "perl", "ruby", "node", "php", "lua", "awk"})
PRIVILEGE_COMMANDS = frozenset({"sudo", "sudoedit", "su", "doas", "pkexec", "run0"})
WRAPPERS = frozenset(
    {"command", "builtin", "env", "exec", "nice", "nohup", "setsid", "stdbuf", "time",
     "timeout", "watch", "xargs"}
)
OPAQUE_COMMANDS = frozenset({"eval", "source", "."})
SHELL_KEYWORDS = frozenset(
    {"!", "case", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if",
     "select", "then", "until", "while", "[[", "coproc"}
)
NETWORK_COMMANDS = frozenset(
    {"curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "telnet", "ftp"}
)
DELETE_COMMANDS = frozenset({"rm", "rmdir", "unlink", "shred"})
WRITE_COMMANDS = frozenset(
    {"chmod", "chown", "chgrp", "cp", "dd", "install", "ln", "mkdir", "mv", "sed", "tee",
     "touch", "truncate"}
)
NEVER_COMMANDS = frozenset({"halt", "init", "poweroff", "reboot", "shutdown", "telinit"})

# Path patterns for credentials. A pattern without "/" matches any single path
# component; a pattern with "/" matches the whole path.
SENSITIVE_PATTERNS = (
    ".aws", ".gnupg", ".kube", ".ssh", ".env", ".env.*", ".envrc", ".git-credentials",
    ".netrc", ".npmrc", ".pypirc", "*.key", "*.p12", "*.pem", "*.pfx", "*credentials*",
    "id_dsa*", "id_ecdsa*", "id_ed25519*", "id_rsa*", "secrets.*",
    "*/.config/gh/*", "*/.docker/config.json", "/etc/shadow", "/etc/sudoers",
    "/etc/sudoers.d/*",
)


@dataclass
class Policy:
    workspace: Path = field(default_factory=Path.cwd)
    # Where relative paths in a command are resolved from. Defaults to the
    # workspace; a caller that knows the agent's real working directory sets it.
    cwd: Path | None = None
    readonly_commands: dict[str, FlagSpec] = field(
        default_factory=lambda: dict(READONLY_COMMANDS)
    )
    sensitive_patterns: tuple[str, ...] = SENSITIVE_PATTERNS
    # Files the agent may never write: the guard's own policy and audit log.
    protected_paths: tuple[Path, ...] = ()
    # Calls carrying one of these flags always go to the human; the reviewer's
    # "allow" is not enough for them.
    human_only: frozenset[Flag] = frozenset({Flag.PRIVILEGED, Flag.OPAQUE})
    # How long to wait for the human before treating silence as "no".
    ask_timeout_seconds: int = 300

    def __post_init__(self) -> None:
        self.workspace = Path(self.workspace).expanduser().resolve()
        self.protected_paths = tuple(Path(p).expanduser().resolve() for p in self.protected_paths)

    @classmethod
    def load(cls, path: str | Path, workspace: str | Path | None = None,
             default_workspace: str | Path | None = None) -> Policy:
        """Read a policy from a TOML file.

        ``workspace`` overrides the file; ``default_workspace`` is used only
        when the file does not name one. Unknown keys and wrongly typed values
        are errors, so a typo cannot silently leave a default in place.
        """
        path = Path(path).expanduser()
        data = tomllib.loads(path.read_text())
        known = {f.name for f in fields(cls)} - {"cwd"}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown policy keys in {path}: {', '.join(sorted(unknown))}")

        kwargs: dict[str, object] = {}
        chosen = workspace or data.get("workspace") or default_workspace
        if chosen:
            kwargs["workspace"] = Path(_typed(chosen, (str, Path), "workspace"))
        if "sensitive_patterns" in data:
            kwargs["sensitive_patterns"] = tuple(_strings(data, "sensitive_patterns"))
        if "protected_paths" in data:
            kwargs["protected_paths"] = tuple(Path(p) for p in _strings(data, "protected_paths"))
        if "human_only" in data:
            kwargs["human_only"] = frozenset(Flag(n) for n in _strings(data, "human_only"))
        if "ask_timeout_seconds" in data:
            kwargs["ask_timeout_seconds"] = _typed(data["ask_timeout_seconds"], int,
                                                   "ask_timeout_seconds")
        if "readonly_commands" in data:
            commands = dict(READONLY_COMMANDS)
            table = _typed(data["readonly_commands"], dict, "readonly_commands")
            for name, spec in table.items():
                commands[name] = _flag_spec(name, spec)
            kwargs["readonly_commands"] = commands
        policy = cls(**kwargs)  # type: ignore[arg-type]
        # The policy file itself is always protected.
        policy.protected_paths = (*policy.protected_paths, path.resolve())
        return policy


def _typed(value: object, kind: type | tuple[type, ...], key: str):
    if not isinstance(value, kind) or isinstance(value, bool):
        raise ValueError(f"policy key {key} has the wrong type")
    return value


def _strings(data: dict, key: str) -> list[str]:
    value = _typed(data[key], list, key)
    for item in value:
        _typed(item, str, key)
    return value


def _flag_spec(name: str, spec: object) -> FlagSpec:
    key = f"readonly_commands.{name}"
    spec = _typed(spec, dict, key)
    unknown = set(spec) - {"flags", "value_flags", "long", "any"}
    if unknown:
        raise ValueError(f"unknown keys in {key}: {', '.join(sorted(unknown))}")
    any_flag = spec.get("any", False)
    if not isinstance(any_flag, bool):
        raise ValueError(f"policy key {key}.any has the wrong type")
    return FlagSpec(
        flags=_typed(spec.get("flags", ""), str, f"{key}.flags"),
        value_flags=_typed(spec.get("value_flags", ""), str, f"{key}.value_flags"),
        long=tuple(_strings(spec, "long")) if "long" in spec else (),
        any=any_flag,
    )
