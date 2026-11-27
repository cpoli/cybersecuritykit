"""Ptacek and Newsham's reassembly ambiguity, and the normalizer that removes it.

A network monitor sees the packets, not what the host does with them. When
two TCP segments overlap, some stacks keep the bytes that arrived first and
others the bytes that arrived last. Ptacek and Newsham (1998) showed that an
attacker who knows the two policies differ can send a decoy and a real
segment for the same bytes, so the monitor reassembles one stream and the
host another. Handley, Paxson and Kreibich (2001) answered with traffic
normalization: resolve every ambiguity in the network, so both ends see the
same stream.
"""

from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import EvasionResult
from cybersecuritykit.network.core.base import Packet

__all__ = ["OVERLAP_POLICIES", "overlap_evasion", "reassemble"]

OVERLAP_POLICIES = ("first", "last")
"""Which copy of an overlapped byte a stack keeps."""

_ATTACKER = "198.51.100.66"
_VICTIM = "203.0.113.10"


def _check_policy(policy: str, name: str = "policy") -> None:
    if policy not in OVERLAP_POLICIES:
        raise ValueError(f"{name} must be one of {OVERLAP_POLICIES}")


def reassemble(segments: Iterable[Packet], policy: str = "first") -> bytes:
    """The byte stream a receiver builds from TCP data segments.

    Offsets are sequence numbers relative to the lowest one. Segments are
    taken in arrival order; on an overlap the receiver keeps the earlier
    byte under ``"first"`` and the later byte under ``"last"``. The stream
    stops at the first hole.

    Parameters
    ----------
    segments : iterable of Packet
        TCP packets of one direction of one connection; empty payloads are ignored.
    policy : str, optional
        One of :data:`OVERLAP_POLICIES`.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> a = network.Packet(0.0, "198.51.100.1", "203.0.113.1", "tcp", 1, 80, "PA", 100,
    ...                    payload=b"abcd")
    >>> b = network.Packet(0.1, "198.51.100.1", "203.0.113.1", "tcp", 1, 80, "PA", 102,
    ...                    payload=b"XYef")
    >>> detection.reassemble([a, b], "first"), detection.reassemble([a, b], "last")
    (b'abcdef', b'abXYef')
    """
    _check_policy(policy)
    data = []
    for segment in segments:
        if not isinstance(segment, Packet) or segment.protocol != "tcp":
            raise TypeError("segments must be TCP Packet records")
        if segment.payload:
            data.append(segment)
    if not data:
        return b""
    data.sort(key=lambda segment: segment.time)
    base = min(segment.seq for segment in data)
    stream: dict[int, int] = {}
    for segment in data:
        for i, byte in enumerate(segment.payload):
            offset = segment.seq - base + i
            if policy == "last" or offset not in stream:
                stream[offset] = byte
    out = bytearray()
    while len(out) in stream:
        out.append(stream[len(out)])
    return bytes(out)


def overlap_evasion(
    signature: bytes = b"TOY-EXPLOIT",
    *,
    nids_policy: str = "first",
    host_policy: str = "last",
    normalized: bool = False,
) -> EvasionResult:
    """Smuggle ``signature`` past a monitor with one overlapping decoy segment.

    The attacker sends the head of the signature, then the tail twice at the
    same sequence number: the real tail and a decoy of ``x`` bytes, ordered
    so that the host's policy keeps the real one. A monitor with the other
    policy reassembles the decoy and stays quiet. A normalizer in front of
    both rewrites the overlap away (it keeps the first copy), so both
    reassemble the same bytes and the evasion fails, whichever stream that is.

    Parameters
    ----------
    signature : bytes, optional
        At least two bytes, without ``x``.
    nids_policy, host_policy : str, optional
        Overlap policies of the monitor and the host.
    normalized : bool, optional
        Whether a traffic normalizer sits in the path.

    Returns
    -------
    EvasionResult

    References
    ----------
    T. H. Ptacek and T. N. Newsham, "Insertion, evasion, and denial of
    service: eluding network intrusion detection", Secure Networks, Inc.,
    January 1998.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.overlap_evasion(nids_policy="first", host_policy="last").evaded
    True
    >>> detection.overlap_evasion(nids_policy="first", host_policy="first").evaded
    False
    """
    _validation.byte_string(signature, "signature")
    if len(signature) < 2:
        raise ValueError("signature must be at least two bytes")
    if b"x" in signature:
        raise ValueError("signature must not contain the decoy byte x")
    _check_policy(nids_policy, "nids_policy")
    _check_policy(host_policy, "host_policy")
    if not isinstance(normalized, bool):
        raise TypeError("normalized must be a bool")
    split = len(signature) // 2
    head, tail = signature[:split], signature[split:]
    decoy = b"x" * len(tail)
    seq = 1000
    second, third = (tail, decoy) if host_policy == "first" else (decoy, tail)

    def segment(t: float, offset: int, payload: bytes) -> Packet:
        return Packet(
            t,
            _ATTACKER,
            _VICTIM,
            "tcp",
            40000,
            80,
            "PA",
            seq + offset,
            payload=payload,
            label="evasion",
        )

    packets = (segment(0.0, 0, head), segment(0.01, split, second), segment(0.02, split, third))
    if normalized:
        nids_stream = host_stream = reassemble(packets, "first")
    else:
        nids_stream = reassemble(packets, nids_policy)
        host_stream = reassemble(packets, host_policy)
    return EvasionResult(
        packets,
        nids_policy,
        host_policy,
        normalized,
        nids_stream,
        host_stream,
        signature in nids_stream,
        signature in host_stream,
    )
