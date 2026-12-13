from scopeguard import lint_scope, parse_scope


def messages(text):
    return [str(i) for i in lint_scope(parse_scope(text))]


def test_clean_scope_has_no_issues():
    assert messages("in *.example.com\nout blog.example.com\nin 203.0.113.0/24") == []


def test_no_in_rules_is_an_error():
    assert any("no 'in' rules" in m for m in messages("out example.com"))


def test_catch_all_and_tld_wildcards():
    out = messages("in *\nin *.com")
    assert any(m.startswith("error: line 1") for m in out)
    assert any(m.startswith("warning: line 2") and "top-level" in m for m in out)


def test_duplicate_and_cancelled_rules():
    out = messages("in example.com\nin EXAMPLE.com.\nout example.com")
    assert any("duplicate of line 1" in m for m in out)
    assert any("cancelled" in m and m.startswith("error: line 1") for m in out)


def test_cidr_warnings():
    out = messages("in 10.0.0.0/8\nin 203.0.113.9/24\nin 0.0.0.0/0\nin 198.0.0.0/12")
    assert any("line 1" in m and "private" in m for m in out)
    assert any("line 2" in m and "host bits" in m for m in out)
    assert any(m.startswith("error: line 3") for m in out)
    assert any("line 4" in m and "larger than a /16" in m for m in out)
