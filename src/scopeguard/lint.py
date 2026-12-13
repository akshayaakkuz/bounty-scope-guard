"""Sanity checks for a scope file: catch rules that are broader than intended."""

from __future__ import annotations

from dataclasses import dataclass

import ipaddress

from .scope import Scope

_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128")]


def _is_internal(net) -> bool:
    return any(net.version == block.version and net.overlaps(block) for block in _INTERNAL)


@dataclass(frozen=True)
class Issue:
    level: str      # "error" or "warning"
    line_no: int    # 0 for file-level issues
    message: str

    def __str__(self) -> str:
        where = f"line {self.line_no}: " if self.line_no else ""
        return f"{self.level}: {where}{self.message}"


def _key(rule):
    return (rule.host_pattern, rule.network, rule.scheme, rule.ports, rule.path)


def lint_scope(scope: Scope) -> list:
    issues = []
    includes = [r for r in scope.rules if r.include]
    if not includes:
        issues.append(Issue("error", 0, "no 'in' rules: every target will be out of scope"))

    seen = {}
    for rule in scope.rules:
        key = (rule.include,) + _key(rule)
        if key in seen:
            issues.append(Issue("warning", rule.line_no,
                                f"duplicate of line {seen[key]} ({rule.kind} {rule.pattern})"))
        else:
            seen[key] = rule.line_no

    out_keys = {_key(r): r.line_no for r in scope.rules if not r.include}
    for rule in includes:
        if _key(rule) in out_keys:
            issues.append(Issue("error", rule.line_no,
                                f"'in {rule.pattern}' is cancelled by the identical 'out' rule "
                                f"on line {out_keys[_key(rule)]} (out always wins)"))

        if rule.host_pattern is not None:
            labels = rule.host_pattern.split(".")
            if rule.host_pattern == "*":
                issues.append(Issue("error", rule.line_no, "'*' puts every hostname in scope"))
            elif labels[0] == "*" and len(labels) == 2:
                issues.append(Issue("warning", rule.line_no,
                                    f"'{rule.host_pattern}' covers an entire top-level domain"))
        if rule.network is not None:
            net = rule.network
            if rule.host_bits_set:
                issues.append(Issue("warning", rule.line_no,
                                    f"'{rule.pattern}' has host bits set; read as {net}"))
            if net.prefixlen == 0:
                issues.append(Issue("error", rule.line_no,
                                    f"'{rule.pattern}' puts every address in scope"))
            elif _is_internal(net):
                issues.append(Issue("warning", rule.line_no,
                                    f"'{rule.pattern}' is private, loopback or link-local address "
                                    "space; in-scope internal ranges are unusual, check the brief"))
            elif net.version == 4 and net.prefixlen < 16:
                issues.append(Issue("warning", rule.line_no,
                                    f"'{rule.pattern}' is larger than a /16 "
                                    f"({net.num_addresses:,} addresses)"))
    return sorted(issues, key=lambda issue: (issue.line_no, issue.level))
