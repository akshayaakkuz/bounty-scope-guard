"""Scope file parsing and deny-wins, default-deny matching.

Scope file format, one rule per line:

    # comment
    in   *.example.com
    in   example.com
    out  blog.example.com
    in   203.0.113.0/24
    in   https://app.example.net/api/*
    in   shop.example.org:443,8443

A rule is ``in`` or ``out`` followed by a pattern:

    [scheme://] host [:port[,port...]] [/path]

* host is an exact name, a wildcard name, an IP address or a CIDR block.
  ``*.example.com`` matches subdomains at any depth but NOT ``example.com``.
  A ``*`` inside a label (``api-*.example.com``) matches within that label only.
* a rule with a scheme, port list or path only matches targets for which that
  part is known and equal; a rule without them matches any value.
* a path without ``*`` matches that path and everything beneath it;
  with ``*`` it is a glob over the whole path.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional, Union

from .targets import Target, TargetError, normalize_host, normalize_path, parse_target

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

_LINE_RE = re.compile(r"^(in|out)\s*:?\s+(\S+)$", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://(.*)$")
_PORTS_RE = re.compile(r"^(.*?):(\d{1,5}(?:,\d{1,5})*)$")


class ScopeSyntaxError(ValueError):
    def __init__(self, line_no: int, message: str):
        super().__init__(f"line {line_no}: {message}")
        self.line_no = line_no
        self.message = message


@dataclass(frozen=True)
class Rule:
    include: bool
    pattern: str                              # as written in the scope file
    line_no: int
    host_pattern: Optional[str] = None        # normalised name pattern
    host_regex: Optional[re.Pattern] = field(default=None, compare=False, repr=False)
    network: Optional[IPNetwork] = None
    host_bits_set: bool = False               # CIDR was written with host bits
    scheme: Optional[str] = None
    ports: Optional[frozenset] = None
    path: Optional[str] = None
    path_regex: Optional[re.Pattern] = field(default=None, compare=False, repr=False)

    @property
    def kind(self) -> str:
        return "in" if self.include else "out"

    def matches(self, target: Target) -> bool:
        if self.network is not None:
            if target.ip is None or target.ip.version != self.network.version:
                return False
            if target.ip not in self.network:
                return False
        else:
            if target.ip is not None or not self.host_regex.match(target.host):
                return False
        if self.scheme is not None and target.scheme != self.scheme:
            return False
        if self.ports is not None and target.port not in self.ports:
            return False
        if self.path_regex is not None and not self.path_regex.match(target.path):
            return False
        return True


@dataclass(frozen=True)
class Verdict:
    target: str
    in_scope: bool
    reason: str                 # allowed | denied | no-match | invalid
    rule: Optional[Rule] = None
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "target": self.target,
            "in_scope": self.in_scope,
            "reason": self.reason,
            "rule": f"{self.rule.kind} {self.rule.pattern}" if self.rule else None,
            "line": self.rule.line_no if self.rule else None,
            "detail": self.detail,
        }


def _host_regex(pattern: str) -> re.Pattern:
    labels = pattern.split(".")
    parts = []
    for index, label in enumerate(labels):
        if index == 0 and label == "*" and len(labels) > 1:
            parts.append(r"(?:[^.]+\.)+")
            continue
        parts.append(re.escape(label).replace(r"\*", "[^.]*"))
        if index != len(labels) - 1:
            parts.append(r"\.")
    return re.compile("^" + "".join(parts) + "$")


def _path_regex(path: str) -> re.Pattern:
    if "*" in path:
        body = ".*".join(re.escape(piece) for piece in path.split("*"))
        return re.compile("^" + body + "$")
    base = path.rstrip("/")
    return re.compile("^" + re.escape(base) + "(?:/.*)?$")


def _parse_rule(kind: str, pattern: str, line_no: int) -> Rule:
    include = kind.lower() == "in"
    rest = pattern
    scheme = None
    match = _SCHEME_RE.match(rest)
    if match:
        scheme, rest = match.group(1).lower(), match.group(2)

    # CIDR first: its "/" is a prefix length, not a path.
    try:
        network = ipaddress.ip_network(rest, strict=False)
    except ValueError:
        network = None
    if network is not None and "/" in rest:
        strict_ok = True
        try:
            ipaddress.ip_network(rest, strict=True)
        except ValueError:
            strict_ok = False
        return Rule(include, pattern, line_no, network=network,
                    host_bits_set=not strict_ok, scheme=scheme)

    path = None
    if rest.startswith("["):                      # [v6]:port/path
        end = rest.find("]")
        if end == -1:
            raise ScopeSyntaxError(line_no, "unclosed '[' in IPv6 literal")
        authority, tail = rest[: end + 1], rest[end + 1:]
        slash = tail.find("/")
        if slash != -1:
            path, tail = tail[slash:], tail[:slash]
        authority += tail
    else:
        slash = rest.find("/")
        authority = rest if slash == -1 else rest[:slash]
        if slash != -1:
            path = rest[slash:]

    ports = None
    host_text = authority
    if not _is_ip(authority):
        port_match = _PORTS_RE.match(authority)
        if port_match:
            host_text = port_match.group(1)
            numbers = [int(p) for p in port_match.group(2).split(",")]
            if any(not 0 < n < 65536 for n in numbers):
                raise ScopeSyntaxError(line_no, "port out of range")
            ports = frozenset(numbers)
    host_text = host_text.strip("[]") if host_text.startswith("[") else host_text
    if not host_text:
        raise ScopeSyntaxError(line_no, "missing host")

    path_value = path_regex = None
    if path is not None and path != "/":
        try:
            path_value = normalize_path(path) if "*" not in path else path
        except TargetError as exc:
            raise ScopeSyntaxError(line_no, str(exc)) from None
        path_regex = _path_regex(path_value)

    if _is_ip(host_text):
        address = ipaddress.ip_address(host_text)
        network = ipaddress.ip_network(f"{address}/{address.max_prefixlen}")
        return Rule(include, pattern, line_no, network=network, scheme=scheme,
                    ports=ports, path=path_value, path_regex=path_regex)

    host_pattern = _normalize_host_pattern(host_text, line_no)
    return Rule(include, pattern, line_no, host_pattern=host_pattern,
                host_regex=_host_regex(host_pattern), scheme=scheme, ports=ports,
                path=path_value, path_regex=path_regex)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def _normalize_host_pattern(text: str, line_no: int) -> str:
    text = text.lower().rstrip(".")
    if text == "*":
        return text
    # Validate with wildcards swapped for a placeholder letter.
    try:
        probe = normalize_host(text.replace("*", "x"))
    except TargetError as exc:
        raise ScopeSyntaxError(line_no, f"bad host pattern: {exc}") from None
    if "*" not in text:
        return probe
    if not text.isascii():
        raise ScopeSyntaxError(line_no, "write wildcard IDN patterns in punycode")
    return text


class Scope:
    """An ordered list of rules. Any matching ``out`` rule wins; no match means out."""

    def __init__(self, rules: Iterable[Rule]):
        self.rules = list(rules)
        self._out = [r for r in self.rules if not r.include]
        self._in = [r for r in self.rules if r.include]

    def check(self, raw_target: str) -> Verdict:
        try:
            target = parse_target(raw_target)
        except TargetError as exc:
            return Verdict(raw_target.strip(), False, "invalid", detail=str(exc))
        for rule in self._out:
            if rule.matches(target):
                return Verdict(target.raw.strip(), False, "denied", rule)
        for rule in self._in:
            if rule.matches(target):
                return Verdict(target.raw.strip(), True, "allowed", rule)
        return Verdict(target.raw.strip(), False, "no-match")

    def check_many(self, targets: Iterable[str]) -> list:
        verdicts = []
        for line in targets:
            line = line.strip()
            if line and not line.startswith("#"):
                verdicts.append(self.check(line))
        return verdicts


def parse_scope(text: str) -> Scope:
    rules = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        match = _LINE_RE.match(line)
        if not match:
            raise ScopeSyntaxError(line_no, "expected 'in <pattern>' or 'out <pattern>'")
        rules.append(_parse_rule(match.group(1), match.group(2), line_no))
    return Scope(rules)


def parse_scope_file(path) -> Scope:
    return parse_scope(Path(path).read_text(encoding="utf-8"))
