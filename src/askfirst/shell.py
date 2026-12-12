"""A small, deliberately pessimistic shell tokenizer.

The rules need to know which programs a command line runs and which files it
names. They do not need to *execute* shell grammar, so instead of modelling
all of it this module models the easy part exactly and reports everything else
as "opaque". An opaque command is never allowed without a second opinion.

Modelled exactly: words, single and double quotes, backslash escapes, the
operators ``; & && || | |& ( )``, and redirections.

Reported as opaque: command substitution (``$(...)`` and backticks), variable
expansion, ``$'...'`` quoting, process substitution, here-documents, brace
expansion, bracket patterns, ``~user``-style tilde forms, control characters,
unusual whitespace and unbalanced quotes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SEPARATORS = {";", "&", "&&", "||", "|", "|&", "(", ")"}
_OPERATOR_CHARS = set(";&|()<>")
_OPERATORS = sorted(
    {";", "&", "&&", "||", "|", "|&", "(", ")", "<", ">", ">>", ">&", "<&", ">|", "&>",
     "&>>", "<>"},
    key=len,
    reverse=True,
)
_GLOB_CHARS = set("*?[")


@dataclass(frozen=True)
class Word:
    text: str
    glob: bool = False  # contains an unquoted * ? or [


@dataclass
class Segment:
    """One simple command: its words, its redirections, and how it is fed."""

    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word]] = field(default_factory=list)
    piped_from_previous: bool = False

    @property
    def argv(self) -> list[str]:
        return [w.text for w in self.words]


@dataclass
class Parsed:
    segments: list[Segment]
    opaque: list[str]  # human-readable reasons; empty means fully understood


def parse(command: str) -> Parsed:
    tokens, opaque = _tokenize(command)
    segments: list[Segment] = []
    current = Segment()
    pending_redirect: str | None = None

    def close() -> None:
        nonlocal current
        if current.words or current.redirects:
            segments.append(current)
        current = Segment()

    for index, token in enumerate(tokens):
        if token[0] == "op":
            value = token[1]
            if pending_redirect is not None:
                opaque.append("redirection without a target")
                pending_redirect = None
            if value in SEPARATORS:
                close()
                current.piped_from_previous = value in ("|", "|&")
            else:
                pending_redirect = value
            continue
        word: Word = token[1]
        if pending_redirect is not None:
            current.redirects.append((pending_redirect, word))
            pending_redirect = None
        elif word.text.isdigit() and _is_fd_prefix(tokens, index):
            continue  # file-descriptor prefix such as the 2 in "2>/dev/null"
        else:
            current.words.append(word)
    if pending_redirect is not None:
        opaque.append("redirection without a target")
    close()
    return Parsed(segments=segments, opaque=opaque)


def _is_fd_prefix(tokens: list[tuple], index: int) -> bool:
    """True when the digits at ``index`` are glued to a following redirection."""
    if index + 1 >= len(tokens):
        return False
    following = tokens[index + 1]
    return following[0] == "op" and following[1] not in SEPARATORS and following[2]


def _tokenize(command: str) -> tuple[list[tuple], list[str]]:
    """Split into ("word", Word) and ("op", text, adjacent_to_previous_word)."""
    tokens: list[tuple] = []
    opaque: list[str] = []
    buf: list[str] = []
    has_word = False  # distinguishes '' (an empty word) from no word at all
    glob = False
    i, n = 0, len(command)

    def note(reason: str) -> None:
        if reason not in opaque:
            opaque.append(reason)

    def flush() -> None:
        nonlocal buf, has_word, glob
        if has_word:
            tokens.append(("word", Word("".join(buf), glob)))
        buf, has_word, glob = [], False, False

    def dollar(at: int) -> None:
        nxt = command[at + 1] if at + 1 < n else ""
        if nxt == "(":
            note("command substitution")
        elif nxt in ("'", '"'):
            note("dollar quoting")
        elif nxt and (nxt == "_" or nxt.isalnum() or nxt in "{@*#?$!-"):
            note("variable expansion")

    while i < n:
        c = command[i]
        if c == "\\":
            if i + 1 < n:
                if command[i + 1] != "\n":
                    buf.append(command[i + 1])
                    has_word = True
                i += 2
            else:
                note("trailing backslash")
                i += 1
        elif c == "'":
            end = command.find("'", i + 1)
            if end == -1:
                note("unbalanced quote")
                end = n
            buf.append(command[i + 1 : end])
            has_word = True
            i = end + 1
        elif c == '"':
            i += 1
            closed = False
            while i < n:
                d = command[i]
                if d == '"':
                    closed = True
                    i += 1
                    break
                if d == "\\" and i + 1 < n and command[i + 1] in '"\\$`\n':
                    if command[i + 1] != "\n":
                        buf.append(command[i + 1])
                    i += 2
                    continue
                if d == "`":
                    note("command substitution")
                elif d == "$":
                    dollar(i)
                buf.append(d)
                i += 1
            if not closed:
                note("unbalanced quote")
            has_word = True
        elif c == "`":
            note("command substitution")
            buf.append(c)
            has_word = True
            i += 1
        elif c == "$":
            dollar(i)
            buf.append(c)
            has_word = True
            i += 1
        elif c == "\n":
            flush()
            tokens.append(("op", ";", False))
            i += 1
        elif c in " \t":
            flush()
            i += 1
        elif c.isspace() or not c.isprintable():
            # The shell splits words on space, tab and newline only. Anything
            # else that looks like a gap is part of a word there, so do not
            # guess what a human reader or this tokenizer would make of it.
            note("unusual whitespace or control character")
            buf.append(c)
            has_word = True
            i += 1
        elif c == "#" and not has_word:
            end = command.find("\n", i)
            i = n if end == -1 else end
        elif c in _OPERATOR_CHARS:
            adjacent = has_word
            flush()
            if command.startswith("<<", i):
                note("here-document")
            if command.startswith(("<(", ">("), i):
                note("process substitution")
            op = next(o for o in _OPERATORS if command.startswith(o, i))
            tokens.append(("op", op, adjacent))
            i += len(op)
        else:
            if c in _GLOB_CHARS:
                glob = True
                if c == "[":
                    # Bracket patterns differ between shells and Python's glob.
                    note("bracket pattern")
            elif c in "{}":
                note("brace expansion")
            elif c == "~" and not has_word and command[i + 1 : i + 2] not in ("", "/", " ", "\t",
                                                                               "\n", ";", "&",
                                                                               "|", ")"):
                note("tilde expansion")  # ~user, ~+, ~-
            buf.append(c)
            has_word = True
            i += 1
    flush()
    return tokens, opaque
