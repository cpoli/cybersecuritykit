"""Small helpers shared by the protocol simulators: transcripts and integer encoding."""

from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.protocols.core.base import ProtocolMessage

__all__: list[str] = ["encode_int", "transcript"]


def transcript(entries: Iterable[tuple[str, str, str]]) -> tuple[ProtocolMessage, ...]:
    """Number ``(sender, receiver, label)`` triples from 1 into protocol messages.

    Examples
    --------
    >>> from cybersecuritykit.protocols.utils import transcript
    >>> transcript([("A", "B", "g^a")])[0]
    ProtocolMessage(step=1, sender='A', receiver='B', label='g^a')
    """
    return tuple(
        ProtocolMessage(step, sender, receiver, label)
        for step, (sender, receiver, label) in enumerate(entries, start=1)
    )


def encode_int(x: int) -> bytes:
    """Big-endian bytes of a non-negative integer, at least one byte long.

    Examples
    --------
    >>> from cybersecuritykit.protocols.utils import encode_int
    >>> encode_int(0), encode_int(258)
    (b'\\x00', b'\\x01\\x02')
    """
    _validation.integer(x, "x")
    return x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
