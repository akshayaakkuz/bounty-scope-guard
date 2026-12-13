import pytest

from scopeguard import ScopeSyntaxError, parse_scope

SCOPE = parse_scope("""
# comment line
in   *.example.com
in   example.com
in:  https://app.example.net/api/*
in   shop.example.org:443,8443
in   203.0.113.0/24
in   2001:db8::/32
in   api-*.example.io
out  blog.example.com      # trailing comment
out  *.corp.example.com
out  example.com/admin
out  203.0.113.7
""")


def verdict(target):
    v = SCOPE.check(target)
    return v.in_scope, v.reason


@pytest.mark.parametrize("target", [
    "api.example.com",
    "a.b.c.example.com",
    "EXAMPLE.com.",
    "https://example.com./",
    "https://example.com/public",
    "https://app.example.net/api/orders",
    "shop.example.org:8443",
    "https://shop.example.org/cart",        # https implies port 443
    "203.0.113.50",
    "http://203.0.113.50:8080/x",
    "2001:db8::1",
    "api-eu.example.io",
])
def test_in_scope(target):
    assert verdict(target) == (True, "allowed")


@pytest.mark.parametrize("target", [
    "blog.example.com",
    "vpn.corp.example.com",
    "a.b.corp.example.com",
    "https://example.com/admin",
    "https://example.com/admin/users",
    "https://example.com/public/../admin",
    "https://example.com/%61dmin",
    "https://example.com/admin;x=1",
    "203.0.113.7",
    "http://[::ffff:203.0.113.7]/",
])
def test_out_rule_wins_over_in_rule(target):
    assert verdict(target) == (False, "denied")


@pytest.mark.parametrize("target", [
    "notexample.com",                        # suffix without a dot boundary
    "example.com.evil.test",                 # in-scope name used as a prefix
    "https://example.com@evil.test/",        # userinfo trick
    "example.net",
    "https://app.example.net/api/../internal",
    "http://app.example.net/api/orders",     # rule is https only
    "app.example.net",                       # scheme and path unknown
    "shop.example.org:8080",
    "shop.example.org",                      # port unknown, rule is port-limited
    "198.51.100.1",
    "2001:db9::1",
    "api-eu.x.example.io",                   # in-label wildcard does not span dots
])
def test_default_deny(target):
    assert verdict(target) == (False, "no-match")


def test_admin_prefix_is_a_path_boundary():
    assert verdict("https://example.com/administrator") == (True, "allowed")


def test_wildcard_does_not_match_apex():
    scope = parse_scope("in *.example.com")
    assert not scope.check("example.com").in_scope
    assert scope.check("www.example.com").in_scope


def test_cidr_never_matches_a_hostname():
    scope = parse_scope("in 203.0.113.0/24")
    assert not scope.check("host.example.com").in_scope


def test_invalid_target_is_out_with_reason():
    v = SCOPE.check("https://evil.test\\@example.com/")
    assert (v.in_scope, v.reason) == (False, "invalid")
    assert "backslash" in v.detail


def test_verdict_reports_rule_and_line():
    v = SCOPE.check("blog.example.com")
    assert v.rule.pattern == "blog.example.com" and v.rule.line_no == 10
    assert v.as_dict()["rule"] == "out blog.example.com"


def test_check_many_skips_blanks_and_comments():
    assert len(SCOPE.check_many(["", "# x", "example.com", "  "])) == 1


def test_ip_rule_with_port_and_ipv6_rule_with_port():
    scope = parse_scope("in 203.0.113.9:8443\nin [2001:db8::5]:443")
    assert scope.check("https://203.0.113.9:8443/").in_scope
    assert not scope.check("https://203.0.113.9/").in_scope
    assert scope.check("https://[2001:db8::5]/").in_scope


@pytest.mark.parametrize("text", [
    "allow example.com",
    "in",
    "in exa_mple..com",
    "in example.com:70000",
    "in [2001:db8::1",
])
def test_bad_scope_lines_raise_with_line_number(text):
    with pytest.raises(ScopeSyntaxError) as excinfo:
        parse_scope("# header\n" + text)
    assert excinfo.value.line_no == 2
