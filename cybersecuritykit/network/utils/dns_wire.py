"""DNS messages in RFC 1035 wire format, built as bytes and never sent.

Only what the simulations need: a query with one question, and a response
that repeats the question and carries A records. Names must lie under
:data:`~cybersecuritykit.constants.EXAMPLE_DOMAIN`.
"""

import ipaddress
import struct
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.network.utils.addresses import check_address, check_name

__all__ = ["dns_query", "dns_response", "encode_name"]

TYPE_A = 1
CLASS_IN = 1


def encode_name(name: str) -> bytes:
    """Length-prefixed labels ending with the zero-length root label (RFC 1035, 3.1)."""
    check_name(name)
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def dns_query(txid: int, name: str, qtype: int = TYPE_A) -> bytes:
    """A recursive query for ``name``: 12-byte header plus one question."""
    _validation.integer(txid, "txid")
    if txid > 0xFFFF:
        raise ValueError("txid must fit in 16 bits")
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


def dns_response(txid: int, name: str, addresses: Sequence[str], ttl: int = 300) -> bytes:
    """A response repeating the question, with one A record per address.

    Each answer points back to the question name with the compression
    pointer ``0xc00c`` (RFC 1035, 4.1.4), so it costs 16 bytes.
    """
    _validation.integer(ttl, "ttl")
    for address in addresses:
        check_address(address)
    question = dns_query(txid, name)[12:]
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, len(addresses), 0, 0)
    answers = b"".join(
        struct.pack("!HHHIH", 0xC00C, TYPE_A, CLASS_IN, ttl, 4)
        + ipaddress.IPv4Address(address).packed
        for address in addresses
    )
    return header + question + answers
