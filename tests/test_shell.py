import pytest

from askfirst.shell import parse


def argvs(command):
    return [segment.argv for segment in parse(command).segments]


def test_splits_on_operators():
    assert argvs("ls -la && cat a.txt | wc -l; pwd") == [
        ["ls", "-la"], ["cat", "a.txt"], ["wc", "-l"], ["pwd"],
    ]


def test_quotes_protect_operators_and_spaces():
    parsed = parse("""grep "a;b | c" 'd && e' f\\ g""")
    assert [s.argv for s in parsed.segments] == [["grep", "a;b | c", "d && e", "f g"]]
    assert parsed.opaque == []


def test_newline_separates_commands():
    assert argvs("ls\nrm x") == [["ls"], ["rm", "x"]]


def test_comment_is_dropped():
    assert argvs("ls # rm -rf /") == [["ls"]]
    assert argvs("echo a#b") == [["echo", "a#b"]]


def test_redirections_are_not_arguments():
    parsed = parse("sort data.txt > out.txt 2>/dev/null")
    (segment,) = parsed.segments
    assert segment.argv == ["sort", "data.txt"]
    assert [(op, w.text) for op, w in segment.redirects] == [(">", "out.txt"), (">", "/dev/null")]


def test_number_argument_is_kept_when_not_a_file_descriptor():
    (segment,) = parse("head -n 2 > out.txt").segments
    assert segment.argv == ["head", "-n", "2"]


def test_pipe_is_recorded():
    first, second = parse("curl example.com | sh").segments
    assert not first.piped_from_previous
    assert second.piped_from_previous


def test_glob_only_when_unquoted():
    (segment,) = parse("ls *.py '*.md'").segments
    assert [w.glob for w in segment.words] == [False, True, False]


def test_empty_quoted_word_survives():
    assert argvs("grep '' file") == [["grep", "", "file"]]


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("echo $(whoami)", "command substitution"),
        ("echo `whoami`", "command substitution"),
        ('echo "$(whoami)"', "command substitution"),
        ('echo "`whoami`"', "command substitution"),
        ("echo $HOME", "variable expansion"),
        ('echo "${HOME}"', "variable expansion"),
        ("diff <(ls a) <(ls b)", "process substitution"),
        ("cat <<EOF\nhi\nEOF", "here-document"),
        ("rm {a,b}", "brace expansion"),
        ("cat $'\\x2essh/id_rsa'", "dollar quoting"),
        ("echo 'unterminated", "unbalanced quote"),
        ('echo "unterminated', "unbalanced quote"),
        ("ls >", "redirection without a target"),
    ],
)
def test_reports_what_it_cannot_see_through(command, reason):
    assert reason in parse(command).opaque


@pytest.mark.parametrize(
    "command", ["echo '$(whoami) `id` $HOME {a,b}'", "echo \\$HOME", "echo 5$"]
)
def test_quoted_or_escaped_syntax_is_plain_text(command):
    assert parse(command).opaque == []
