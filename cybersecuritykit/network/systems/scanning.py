"""Port scanning and Nmap's stealth scans (1997).

Fyodor's "The Art of Port Scanning" (Phrack 51, 1997) collected the ways a
scanner can read a host's ports from how its TCP stack answers, and released
Nmap to run them. A *connect* scan finishes the handshake, so the service
sees, and may log, the connection. A *SYN* (half-open) scan resets after the
SYN-ACK, and the application never hears of it. The *FIN*, *Xmas* (FIN, PSH,
URG) and *null* scans exploit a line of RFC 793: a closed port answers a
segment without SYN, RST or ACK with RST, while an open port drops it
silently. An *ACK* scan asks only whether a filter sits in front of the port.

The verdicts are read from the answer:

========  ==============  ==============  ===============
kind      SYN-ACK         RST             no answer
========  ==============  ==============  ===============
connect   open            closed          filtered
syn       open            closed          filtered
fin/xmas  --              closed          open|filtered
null      --              closed          open|filtered
ack       --              unfiltered      filtered
========  ==============  ==============  ===============

The targets are :class:`~cybersecuritykit.network.core.base.HostStack`
objects; nothing is sent on a network.

References
----------
Fyodor, "The Art of Port Scanning", Phrack 7(51), article 11, September 1997.
J. Postel, "Transmission Control Protocol", RFC 793, September 1981, p. 65.
"""

import random
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import (
    SCAN_KINDS,
    HostStack,
    Packet,
    ScanResult,
    Traffic,
)
from cybersecuritykit.network.utils.addresses import check_address, check_port

__all__ = ["SCANNER", "port_scan"]

SCANNER = "198.51.100.66"
"""The default scanning host."""

_PROBE_FLAGS = {"connect": "S", "syn": "S", "fin": "F", "xmas": "FPU", "null": "", "ack": "A"}
_RTT = 0.002


def _answer(host: HostStack, kind: str, port: int) -> str | None:
    """The flags of the target's reply to one probe, or None for silence."""
    if port in host.filtered_ports:
        return None
    opened = port in host.open_ports
    if kind in ("connect", "syn"):
        return "SA" if opened else "RA"
    if kind == "ack":
        return "R"
    if opened and host.style == "rfc793":
        return None
    return "RA"


def _verdict(kind: str, reply: str | None) -> str:
    if kind in ("connect", "syn"):
        return {"SA": "open", "RA": "closed", None: "filtered"}[reply]
    if kind == "ack":
        return "filtered" if reply is None else "unfiltered"
    return "open|filtered" if reply is None else "closed"


def port_scan(
    host: HostStack,
    ports: Iterable[int],
    *,
    kind: str = "syn",
    scanner: str = SCANNER,
    rate: float = 100.0,
    seed: int = DEFAULT_SEED,
) -> ScanResult:
    """Scan ``ports`` on a simulated host with one of Nmap's techniques.

    Ports are probed once each, in a seeded random order, at a steady
    ``rate``. A connect scan answers a SYN-ACK with the handshake's final
    ACK, so the service accepts the connection; a SYN scan sends RST instead.

    Parameters
    ----------
    host : HostStack
        The target.
    ports : iterable of int
        Ports to probe, at least one.
    kind : str, optional
        One of :data:`~cybersecuritykit.network.core.base.SCAN_KINDS`.
    scanner : str, optional
        The scanning host.
    rate : float, optional
        Probes per second.
    seed : int, optional
        Seed of the probe order, source ports and sequence numbers.

    Returns
    -------
    cybersecuritykit.network.core.base.ScanResult
        The verdict on every port and the trace of the scan.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> target = network.HostStack("203.0.113.10", open_ports=(22,), filtered_ports=(25,))
    >>> network.port_scan(target, (22, 25, 80), kind="fin", seed=1).states
    ((22, 'open|filtered'), (25, 'open|filtered'), (80, 'closed'))
    """
    if not isinstance(host, HostStack):
        raise TypeError("host must be a HostStack")
    ports = sorted(set(ports))
    if not ports:
        raise ValueError("ports must not be empty")
    for port in ports:
        check_port(port)
    if kind not in SCAN_KINDS:
        raise ValueError(f"kind must be one of {SCAN_KINDS}, got {kind!r}")
    check_address(scanner, "scanner")
    _validation.positive(rate, "rate")
    _validation.seed(seed)
    rng = random.Random(seed)
    order = list(ports)
    rng.shuffle(order)
    target = host.address
    packets: list[Packet] = []
    states: dict[int, str] = {}
    logged = 0
    for i, port in enumerate(order):
        t = i / rate
        sport, seq = rng.randrange(1024, 65536), rng.getrandbits(32)
        ack = (seq + 1) % 2**32
        packets.append(
            Packet(
                t, scanner, target, "tcp", sport, port, _PROBE_FLAGS[kind], seq, label="port_scan"
            )
        )
        reply = _answer(host, kind, port)
        states[port] = _verdict(kind, reply)
        if reply is None:
            continue
        packets.append(
            Packet(
                t + _RTT,
                target,
                scanner,
                "tcp",
                port,
                sport,
                reply,
                rng.getrandbits(32) if reply == "SA" else 0,
                ack if "A" in reply else 0,
                label="port_scan",
            )
        )
        if reply == "SA":
            finish = "A" if kind == "connect" else "R"
            logged += kind == "connect"
            packets.append(
                Packet(
                    t + 2 * _RTT,
                    scanner,
                    target,
                    "tcp",
                    sport,
                    port,
                    finish,
                    ack,
                    label="port_scan",
                )
            )
    packets.sort(key=lambda packet: packet.time)
    traffic = Traffic(tuple(packets), 0.0, len(order) / rate + 2 * _RTT)
    return ScanResult(kind, tuple(sorted(states.items())), len(order), logged, traffic)
