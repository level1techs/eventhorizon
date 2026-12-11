"""Values the helper-script generators are allowed to embed.

The generated scripts carry the collector address into PowerShell literals,
into here-strings that become nxlog, Fluent Bit and Winlogbeat configuration,
and into bash and Python. Escaping correctly for each of those contexts is
fragile, so the generators accept only values whose characters are inert in
all of them:

* host: a DNS name made of letter, digit and hyphen labels, or an IPv4
  literal (IPv6 is refused until the generators bracket it);
* port: a decimal number from 1 to 65535;
* ingest token: letters, digits and ``. _ ~ + / = -`` (URL-safe and base64).

``substitute_once`` fills a template's placeholders in a single pass, so text
inserted for one placeholder is never scanned for another.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass

SCHEMES = ("http", "https")

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PORT = re.compile(r"[0-9]{1,5}")
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]*")


def normalize_host(value: object) -> str:
    """Return ``value`` as a lowercase DNS name or IPv4 literal.

    Raises ValueError for anything else: IPv6, ports, paths, user info,
    whitespace inside the value, and every shell or PowerShell metacharacter.
    """
    host = str(value if value is not None else "").strip().lower()
    if not host:
        raise ValueError("the collector host is empty")
    if len(host) > 253:
        raise ValueError("the collector host is longer than 253 characters")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if address.version != 4:
            raise ValueError("IPv6 collector addresses are not supported yet; use a host name")
        return str(address)
    labels = host.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels) or labels[-1].isdigit():
        raise ValueError(f"{host!r} is not a valid host name or IPv4 address")
    return host


def normalize_port(value: object) -> str:
    """Return ``value`` as a decimal port string; raise ValueError otherwise."""
    text = str(value if value is not None else "").strip()
    if not _PORT.fullmatch(text) or not 1 <= int(text) <= 65535:
        raise ValueError(f"{text!r} is not a port number from 1 to 65535")
    return str(int(text))


def require_embeddable_token(value: object) -> str:
    """Return the ingest token unchanged if every script context can carry it."""
    token = str(value if value is not None else "")
    if not _TOKEN.fullmatch(token):
        raise ValueError(
            "the ingest token contains characters that generated scripts cannot carry "
            "safely; use letters, digits and . _ ~ + / = - only"
        )
    return token


@dataclass(frozen=True)
class CollectorEndpoint:
    """A validated scheme, host and port that helper scripts may embed."""

    scheme: str
    host: str
    port: str

    def __post_init__(self) -> None:
        scheme = str(self.scheme or "").strip().lower()
        if scheme not in SCHEMES:
            raise ValueError(f"the collector scheme must be http or https, not {scheme!r}")
        object.__setattr__(self, "scheme", scheme)
        object.__setattr__(self, "host", normalize_host(self.host))
        object.__setattr__(self, "port", normalize_port(self.port))

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"


def substitute_once(template: str, replacements: Mapping[str, str]) -> str:
    """Replace every placeholder in one pass; inserted text is never rescanned."""
    if not replacements:
        return template
    keys = sorted(replacements, key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(key) for key in keys))
    return pattern.sub(lambda match: replacements[match.group(0)], template)
