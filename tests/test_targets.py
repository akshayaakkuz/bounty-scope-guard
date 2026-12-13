import ipaddress

import pytest

from scopeguard import TargetError, parse_target


def test_bare_host_has_no_scheme_or_port():
    t = parse_target("Example.COM.")
    assert (t.host, t.scheme, t.port, t.path) == ("example.com", None, None, "/")


def test_url_gets_default_port():
    t = parse_target("https://api.example.com/v1")
    assert (t.scheme, t.port, t.path) == ("https", 443, "/v1")


def test_explicit_port_without_scheme():
    t = parse_target("shop.example.org:8443")
    assert (t.host, t.port, t.scheme) == ("shop.example.org", 8443, None)


def test_userinfo_is_not_the_host():
    assert parse_target("https://example.com@evil.test/").host == "evil.test"


def test_idn_is_punycoded():
    assert parse_target("bücher.example").host == "xn--bcher-kva.example"


@pytest.mark.parametrize("raw,expected", [
    ("https://example.com/a/../admin", "/admin"),
    ("https://example.com/%61dmin", "/admin"),
    ("https://example.com//admin", "/admin"),
    ("https://example.com/a/%2e%2e/admin/", "/admin/"),
    ("https://example.com/admin;jsessionid=1/x", "/admin/x"),
    ("https://example.com/../../etc", "/etc"),
    ("https://example.com", "/"),
])
def test_path_normalisation(raw, expected):
    assert parse_target(raw).path == expected


@pytest.mark.parametrize("raw", ["203.0.113.5", "http://203.0.113.5:8080/x", "2001:db8::1",
                                 "https://[2001:db8::1]:8443/"])
def test_ip_literals(raw):
    assert parse_target(raw).ip is not None


def test_ipv4_mapped_ipv6_is_unwrapped():
    assert parse_target("http://[::ffff:203.0.113.7]/").ip == ipaddress.ip_address("203.0.113.7")


@pytest.mark.parametrize("raw", [
    "",
    "https://evil.test\\@example.com/",     # backslash: browsers and Python disagree
    "http://2130706433/",                   # decimal IP
    "http://0x7f.1/",                       # hex IP
    "127.1",                                # short IP
    "https://exa mple.com/",
    "https://example.com/%2561dmin",        # double encoding
    "https://a@b@example.com/",
    "http://-bad-.example.com/",
    "https://example.com:99999/",
    "https:///nohost",
])
def test_ambiguous_targets_are_rejected(raw):
    with pytest.raises(TargetError):
        parse_target(raw)
