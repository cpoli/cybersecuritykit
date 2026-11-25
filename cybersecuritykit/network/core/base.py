"""Frozen packet, traffic and result dataclasses for :mod:`cybersecuritykit.network`.

A :class:`Packet` is a record of header fields, never bytes on a wire: there
is no socket anywhere in the package, and every address is checked to lie in
an RFC 5737 documentation block.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TypeVar

from cybersecuritykit import _validation
from cybersecuritykit.network.utils.addresses import check_address, check_port, check_time

__all__: list[str] = [
    "ICMP_TYPES",
    "PROTOCOLS",
    "TCP_FLAGS",
    "Packet",
    "SequencePredictionResult",
    "Traffic",
]

PROTOCOLS = ("tcp", "udp", "icmp")
"""Transport protocols a simulated :class:`Packet` may carry."""

TCP_FLAGS = "FSRPAUEC"
"""TCP flag letters: FIN, SYN, RST, PSH, ACK, URG, ECE, CWR."""

ICMP_TYPES = ("echo", "echo-reply", "unreachable", "redirect")
"""ICMP message types the simulations use, carried in :attr:`Packet.flags`."""

_HEADER = {"tcp": 20, "udp": 8, "icmp": 8}
_K = TypeVar("_K")
_V = TypeVar("_V")


def _freeze(mapping: Mapping[_K, _V]) -> Mapping[_K, _V]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True)
class Packet:
    """One simulated IPv4 packet, as header fields.

    Attributes
    ----------
    time : float
        Seconds since the start of the simulation.
    src, dst : str
        Addresses in the RFC 5737 documentation blocks.
    protocol : str
        ``"tcp"``, ``"udp"`` or ``"icmp"``.
    sport, dport : int
        Ports, 0 to 65535; zero for ICMP.
    flags : str
        For TCP, a set of flag letters from :data:`TCP_FLAGS` such as ``"S"``
        or ``"SA"``; for ICMP, one of :data:`ICMP_TYPES`; empty for UDP.
    seq, ack : int
        TCP sequence and acknowledgment numbers, below :math:`2^{32}`.
    payload : bytes
        Application data.
    label : str
        Ground truth for detection: ``"benign"`` or the attack that sent it.
    """

    time: float
    src: str
    dst: str
    protocol: str
    sport: int = 0
    dport: int = 0
    flags: str = ""
    seq: int = 0
    ack: int = 0
    payload: bytes = b""
    label: str = "benign"

    def __post_init__(self) -> None:
        check_time(self.time)
        check_address(self.src, "src")
        check_address(self.dst, "dst")
        if self.protocol not in PROTOCOLS:
            raise ValueError(f"protocol must be one of {PROTOCOLS}")
        check_port(self.sport, "sport")
        check_port(self.dport, "dport")
        if self.protocol == "tcp":
            if any(f not in TCP_FLAGS for f in self.flags) or len(set(self.flags)) != len(
                self.flags
            ):
                raise ValueError(f"TCP flags must be distinct letters from {TCP_FLAGS!r}")
        elif self.protocol == "icmp":
            if self.flags not in ICMP_TYPES:
                raise ValueError(f"ICMP flags must be one of {ICMP_TYPES}")
        elif self.flags:
            raise ValueError("UDP packets carry no flags")
        for name in ("seq", "ack"):
            value = getattr(self, name)
            _validation.integer(value, name)
            if value >= 2**32:
                raise ValueError(f"{name} must be below 2**32")
        _validation.byte_string(self.payload, "payload")
        if not isinstance(self.label, str) or not self.label:
            raise ValueError("label must be a non-empty string")

    @property
    def size(self) -> int:
        """Bytes on the wire: a 20-byte IPv4 header, the transport header, the payload."""
        return 20 + _HEADER[self.protocol] + len(self.payload)


@dataclass(frozen=True)
class Traffic:
    """A time-ordered trace of simulated packets over the window ``[start, end]``.

    This is the interface :mod:`cybersecuritykit.detection` consumes; its
    fields are stable.

    Attributes
    ----------
    packets : tuple of Packet
        Sorted by :attr:`Packet.time`.
    start, end : float
        The observation window in seconds.
    """

    packets: tuple[Packet, ...]
    start: float
    end: float

    def __len__(self) -> int:
        return len(self.packets)

    @property
    def labels(self) -> tuple[str, ...]:
        """The distinct :attr:`Packet.label` values, sorted."""
        return tuple(sorted({packet.label for packet in self.packets}))

    def labelled(self, label: str) -> "Traffic":
        """The packets carrying ``label``, over the same window."""
        kept = tuple(packet for packet in self.packets if packet.label == label)
        return Traffic(kept, self.start, self.end)


@dataclass(frozen=True)
class SequencePredictionResult:
    """Outcome of Morris's blind TCP spoofing attack.

    Attributes
    ----------
    scheme : str
        The server's ISN generator.
    observed : int
        The ISN the attacker saw on its own connection.
    actual : int
        The ISN the server gave the forged connection.
    predictions : tuple of int
        The attacker's guesses, most likely first.
    guesses_used : int
        Blind ACKs sent before success or giving up.
    packets : int
        Packets the attacker sent: its own SYN and RST, the forged SYN, the ACKs.
    success : bool
        Whether a guess completed the forged handshake.
    reason : str
        ``"predicted"``, ``"no guess matched"`` or ``"reset by trusted host"``.
    """

    scheme: str
    observed: int
    actual: int
    predictions: tuple[int, ...]
    guesses_used: int
    packets: int
    success: bool
    reason: str
