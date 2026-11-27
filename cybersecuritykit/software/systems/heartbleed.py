"""Heartbleed: an echo that trusts the length the client claims.

The TLS heartbeat extension (RFC 6520) lets a peer send a payload and a
payload length and get the payload back. OpenSSL 1.0.1 through 1.0.1f copied
``payload_length`` bytes from the request record without checking that the
record held that many, so a 1-byte payload claiming 65535 bytes returned up to
64 KiB of adjacent heap: session keys, passwords, private-key material
(CVE-2014-0160; Durumeric et al., "The Matter of Heartbleed", IMC 2014,
doi:10.1145/2663716.2663755). The fix discards a heartbeat whose claimed length
exceeds the record, silently, as RFC 6520 requires.

Here the "server" is a toy VM program whose record buffer sits directly in
front of a seeded toy secret.
"""

from __future__ import annotations

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import HeartbleedResult, Program
from cybersecuritykit.software.systems.vm import assemble, run

__all__: list[str] = [
    "HEARTBLEED_MAX",
    "RECORD_SIZE",
    "heartbleed",
    "heartbleed_secret",
    "heartbleed_target",
]

RECORD_SIZE = 16
"""int: Largest heartbeat payload the toy server's record buffer holds."""
_SECRET_SIZE = 32
HEARTBLEED_MAX = RECORD_SIZE + _SECRET_SIZE
"""int: Largest claimed length accepted, enough to read the whole secret."""


def heartbleed_secret(seed: int = DEFAULT_SEED) -> bytes:
    """Return the toy server's 32-byte secret, ``key=`` and 28 hex digits.

    Parameters
    ----------
    seed : int, optional
        Seed of the secret.

    Returns
    -------
    bytes
        The secret stored right after the record buffer.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.heartbleed_secret()[:4]
    b'key='
    """
    _validation.seed(seed)
    rng = random.Random(seed)
    return b"key=" + bytes(rng.choice(b"0123456789abcdef") for _ in range(_SECRET_SIZE - 4))


def heartbleed_target(seed: int = DEFAULT_SEED, patched: bool = False) -> Program:
    """Return the toy heartbeat server.

    Input is one claimed-length byte and then the payload. The server reads
    at most :data:`RECORD_SIZE` payload bytes into its record buffer and writes
    back ``claimed`` bytes starting at the buffer.

    Parameters
    ----------
    seed : int, optional
        Seed of the secret behind the buffer.
    patched : bool, optional
        Drop requests whose claimed length exceeds the payload received.

    Returns
    -------
    Program
        The toy server.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.heartbleed_target(), bytes([3]) + b"abc").output
    b'abc'
    """
    if type(patched) is not bool:
        raise TypeError("patched must be a bool")
    secret = ", ".join(str(b) for b in heartbleed_secret(seed))
    check = (
        """
    MOV r3, r1
    LT r3, r2
    JNZ r3, drop
"""
        if patched
        else ""
    )
    return assemble(
        f"""
main:
    MOVI r0, claimed
    MOVI r1, 1
    READ r0, r1
    MOVI r0, record
    MOVI r1, {RECORD_SIZE}
    READ r0, r1
    MOVI r0, claimed
    LDB r2, r0
{check}
    MOVI r0, record
    WRITE r0, r2
drop:
    HALT
.data
claimed: .byte 0
record: .zero {RECORD_SIZE}
secret: .byte {secret}
"""
    )


def heartbleed(
    payload: bytes, claimed_length: int, patched: bool = False, seed: int = DEFAULT_SEED
) -> HeartbleedResult:
    """Send one heartbeat and report what came back beyond the payload.

    Parameters
    ----------
    payload : bytes
        At most :data:`RECORD_SIZE` bytes.
    claimed_length : int
        The length field, at most :data:`HEARTBLEED_MAX`.
    patched : bool, optional
        Attack the fixed server.
    seed : int, optional
        Seed of the server's secret.

    Returns
    -------
    HeartbleedResult
        The response and the leaked bytes.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> result = software.heartbleed(b"bird", 20)
    >>> result.leaked
    b'\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00key='
    """
    _validation.byte_string(payload, "payload")
    if len(payload) > RECORD_SIZE:
        raise ValueError(f"payload must be at most {RECORD_SIZE} bytes")
    _validation.integer(claimed_length, "claimed_length")
    if claimed_length > HEARTBLEED_MAX:
        raise ValueError(f"claimed_length must be at most {HEARTBLEED_MAX}")
    program = heartbleed_target(seed, patched)
    response = run(program, bytes([claimed_length]) + payload).output
    return HeartbleedResult(payload, claimed_length, response, response[len(payload) :])
