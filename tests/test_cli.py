import io
import json
from pathlib import Path

from scopeguard.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SCOPE = str(EXAMPLES / "scope.txt")
TARGETS = str(EXAMPLES / "targets.txt")


def run(*argv):
    out = io.StringIO()
    code = main(list(argv), out=out)
    return code, out.getvalue()


def test_check_json_on_bundled_examples():
    code, text = run("check", SCOPE, TARGETS, "--format", "json")
    rows = json.loads(text)
    assert code == 0
    by_target = {r["target"]: r for r in rows}
    assert by_target["https://api.example.com/v1/users"]["in_scope"] is True
    assert by_target["https://example.com/public/../admin"]["reason"] == "denied"
    assert by_target["example.com.evil.test"]["reason"] == "no-match"
    assert by_target["http://2130706433/"]["reason"] == "invalid"


def test_fail_on_out_sets_exit_code():
    assert run("check", SCOPE, TARGETS, "--fail-on-out")[0] == 1


def test_filter_prints_only_in_scope(tmp_path):
    targets = tmp_path / "t.txt"
    targets.write_text("api.example.com\nblog.example.com\nevil.test\n")
    code, text = run("filter", SCOPE, str(targets))
    assert code == 0 and text == "api.example.com\n"


def test_csv_and_markdown_formats():
    assert run("check", SCOPE, TARGETS, "--format", "csv")[1].startswith("target,in_scope")
    assert run("check", SCOPE, TARGETS, "--format", "md")[1].startswith("| Verdict |")


def test_lint_ok_and_error(tmp_path):
    assert run("lint", SCOPE) == (0, "ok: 9 rules, no issues\n")
    bad = tmp_path / "bad.txt"
    bad.write_text("in *\n")
    assert run("lint", str(bad))[0] == 1


def test_syntax_error_exits_2(tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_text("permit example.com\n")
    assert run("check", str(bad), TARGETS)[0] == 2
