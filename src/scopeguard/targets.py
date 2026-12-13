"""Parse and normalise a target (hostname, host:port, IP or URL).

Normalisation is deliberately strict: anything that different URL parsers are
known to read differently is rejected rather than guessed at, because a wrong
guess here means testing a system nobody authorised.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from typing import Optional, Union
from urllib.parse import unquote, urlsplit

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_STILL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_NUMERIC_LABEL_RE = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")


class TargetError(ValueError):
    """The target cannot be parsed unambiguously."""


@dataclass(frozen=True)
class Target:
    raw: str
    host: str                  # lowercase ASCII hostname, or canonical IP text
    ip: Optional[IPAddress]    # set when the host is an IP literal
    scheme: Optional[str]      # None when the target had no scheme
    port: Optional[int]        # explicit port, else the scheme default, else None
    path: str                  # decoded, dot-segments removed, always starts with "/"


def normalize_host(host: str) -> str:
    """Lowercase, strip the root dot, IDNA-encode, and validate a hostname."""
    host = host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise TargetError("empty host")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise TargetError(f"host is not valid IDNA: {exc}") from None
    if len(host) > 253:
        raise TargetError("host longer than 253 characters")
    labels = host.split(".")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise TargetError(f"invalid hostname label {label!r}")
    if _NUMERIC_LABEL_RE.match(labels[-1]):
        # e.g. "2130706433", "0x7f.1", "127.1": some resolvers read these as IPs.
        raise TargetError("ambiguous numeric host (non-canonical IP notation)")
    return host


def normalize_path(path: str) -> str:
    """Percent-decode once and remove dot segments so /a/../b compares as /b."""
    path = unquote(path or "/")
    if not path.startswith("/"):
        path = "/" + path
    if "\x00" in path:
        raise TargetError("NUL byte in path")
    if _STILL_ENCODED_RE.search(path):
        raise TargetError("double-encoded path (servers disagree on how often to decode)")
    # Drop ";params" from each segment: /admin;x=1 is /admin to many servers.
    path = "/".join(segment.split(";", 1)[0] for segment in path.split("/"))
    trailing = path.endswith("/") or path.endswith("/.") or path.endswith("/..")
    normalised = posixpath.normpath(path)
    if normalised.startswith("//"):
        normalised = "/" + normalised.lstrip("/")
    if trailing and normalised != "/":
        normalised += "/"
    return normalised


def _try_ip(text: str) -> Optional[IPAddress]:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def parse_target(raw: str) -> Target:
    text = raw.strip()
    if not text:
        raise TargetError("empty target")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise TargetError("whitespace or control character in target")
    if "\\" in text:
        # Browsers treat "\" as "/", Python does not: https://evil.test\@good.test
        raise TargetError("backslash in target (parsers disagree on its meaning)")

    # A bare IPv6 literal contains colons and would confuse URL parsing.
    bare_ip = _try_ip(text)
    if bare_ip is not None:
        return Target(raw, str(bare_ip), bare_ip, None, None, "/")

    has_scheme = bool(_SCHEME_RE.match(text))
    try:
        parts = urlsplit(text if has_scheme else "//" + text)
        port = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise TargetError(f"unparseable target: {exc}") from None
    if not hostname:
        raise TargetError("no host in target")
    if parts.netloc.count("@") > 1:
        raise TargetError("more than one '@' in authority")

    scheme = parts.scheme.lower() if has_scheme else None
    ip = _try_ip(hostname)
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        host = str(ip)
    else:
        if ":" in hostname or "%" in hostname:
            raise TargetError("invalid characters in host")
        host = normalize_host(hostname)
    if port is None and scheme is not None:
        port = DEFAULT_PORTS.get(scheme)
    return Target(raw, host, ip, scheme, port, normalize_path(parts.path))
