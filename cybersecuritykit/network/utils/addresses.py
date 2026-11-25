"""Reserved identifiers for simulated hosts, and the checks that keep them reserved.

Every simulated host lives in one of the RFC 5737 documentation blocks
(:data:`cybersecuritykit.constants.DOCUMENTATION_NETWORKS`), is named under
:data:`cybersecuritykit.constants.EXAMPLE_DOMAIN` (``.test``, RFC 2606), has a
MAC address from the RFC 7042 documentation range ``00:00:5e:00:53:00`` to
``00:00:5e:00:53:ff``, and, for BGP, an AS number from the RFC 5398
documentation ranges. None of them can name a real machine.
"""

import ipaddress
import re

from cybersecuritykit import _validation
from cybersecuritykit.constants import DOCUMENTATION_NETWORKS, EXAMPLE_DOMAIN

__all__ = [
    "DOCUMENTATION_ASNS",
    "check_address",
    "check_asn",
    "check_mac",
    "check_name",
    "check_port",
    "check_prefix",
    "check_time",
    "documentation_mac",
    "host_address",
    "host_name",
]

DOCUMENTATION_ASNS = tuple(range(64496, 64512)) + tuple(range(65536, 65552))
"""The 32 AS numbers reserved for documentation by RFC 5398."""

_NETWORKS = tuple(ipaddress.IPv4Network(block) for block in DOCUMENTATION_NETWORKS)
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_MAC = re.compile(r"^00:00:5e:00:53:[0-9a-f]{2}$")


def check_time(value: float, name: str = "time") -> None:
    """Validate a finite, non-negative simulation time in seconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a real number")
    if not 0 <= value < float("inf"):
        raise ValueError(f"{name} must be non-negative and finite")


def check_address(value: str, name: str = "address") -> None:
    """Validate an IPv4 address string inside an RFC 5737 documentation block."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError(f"{name} must be an IPv4 address") from None
    if not any(address in block for block in _NETWORKS):
        raise ValueError(f"{name} must lie in an RFC 5737 documentation network")


def check_prefix(value: str, name: str = "prefix") -> ipaddress.IPv4Network:
    """Validate a CIDR prefix inside an RFC 5737 block and return it parsed."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    try:
        prefix = ipaddress.IPv4Network(value)
    except ValueError:
        raise ValueError(f"{name} must be an IPv4 prefix such as 192.0.2.0/24") from None
    if not any(prefix.subnet_of(block) for block in _NETWORKS):
        raise ValueError(f"{name} must lie in an RFC 5737 documentation network")
    return prefix


def check_port(value: int, name: str = "port") -> None:
    """Validate a TCP or UDP port number, 0 to 65535."""
    _validation.integer(value, name)
    if value > 65535:
        raise ValueError(f"{name} must be at most 65535")


def check_name(value: str, name: str = "name") -> None:
    """Validate a host name under :data:`~cybersecuritykit.constants.EXAMPLE_DOMAIN`."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if value != EXAMPLE_DOMAIN and not value.endswith("." + EXAMPLE_DOMAIN):
        raise ValueError(f"{name} must be {EXAMPLE_DOMAIN} or a name under it")
    labels = value.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise ValueError(f"{name} has an invalid DNS label")


def check_mac(value: str, name: str = "mac") -> None:
    """Validate a lower-case MAC address in the RFC 7042 documentation range."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not _MAC.match(value):
        raise ValueError(f"{name} must lie in the RFC 7042 range 00:00:5e:00:53:00-ff")


def check_asn(value: int, name: str = "asn") -> None:
    """Validate an AS number from the RFC 5398 documentation ranges."""
    _validation.integer(value, name)
    if value not in DOCUMENTATION_ASNS:
        raise ValueError(f"{name} must be a documentation ASN (RFC 5398)")


def host_address(block: int, index: int) -> str:
    """Address ``index`` (0 to 255) of documentation block ``block`` (0 to 2).

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.host_address(2, 10)
    '203.0.113.10'
    """
    _validation.integer(block, "block")
    _validation.integer(index, "index")
    if block >= len(_NETWORKS):
        raise ValueError(f"block must be below {len(_NETWORKS)}")
    if index > 255:
        raise ValueError("index must be at most 255")
    return str(_NETWORKS[block].network_address + index)


def host_name(label: str) -> str:
    """The simulated host name ``label.example.test``.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.host_name("www")
    'www.example.test'
    """
    if not isinstance(label, str) or not _LABEL.match(label):
        raise ValueError("label must be one lower-case DNS label")
    return f"{label}.{EXAMPLE_DOMAIN}"


def documentation_mac(index: int) -> str:
    """MAC address ``index`` (0 to 255) of the RFC 7042 documentation range."""
    _validation.integer(index, "index")
    if index > 255:
        raise ValueError("index must be at most 255")
    return f"00:00:5e:00:53:{index:02x}"
