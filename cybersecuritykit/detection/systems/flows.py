"""Connection summaries: packets grouped into bidirectional flows.

Most network detectors reason about connections, not packets. This module
groups a :class:`~cybersecuritykit.network.core.base.Traffic` trace by
protocol and endpoint pair and classifies how each TCP connection went,
with the state names of Bro's ``conn.log``
(:data:`~cybersecuritykit.detection.core.base.FLOW_STATES`).
"""

from dataclasses import dataclass, field

from cybersecuritykit.detection.core.base import Flow
from cybersecuritykit.detection.utils.inputs import check_traffic
from cybersecuritykit.network.core.base import Packet, Traffic

__all__ = ["ESTABLISHED_STATES", "flows"]

ESTABLISHED_STATES = ("S1", "SF", "RSTO", "RSTR")
"""Flow states in which the responder accepted the connection."""


@dataclass
class _Builder:
    first: Packet
    last: float
    packets: int = 0
    orig_bytes: int = 0
    resp_bytes: int = 0
    payload: bytes = b""
    seen: set[str] = field(default_factory=set)

    def add(self, packet: Packet) -> None:
        outbound = packet.src == self.first.src and packet.sport == self.first.sport
        side = "o" if outbound else "r"
        self.last = packet.time
        self.packets += 1
        if outbound:
            self.orig_bytes += len(packet.payload)
            if packet.payload and not self.payload:
                self.payload = packet.payload
        else:
            self.resp_bytes += len(packet.payload)
        if packet.protocol == "tcp":
            if "S" in packet.flags and "A" in packet.flags and not outbound:
                self.seen.add("synack")
            for flag in "FR":
                if flag in packet.flags:
                    self.seen.add(side + flag)
        elif not outbound:
            self.seen.add("reply")

    def state(self) -> str:
        if self.first.protocol != "tcp":
            return "SF" if "reply" in self.seen else "S0"
        if set(self.first.flags) != {"S"}:
            return "OTH"
        if "synack" not in self.seen:
            return "REJ" if "rR" in self.seen else "S0"
        if "oR" in self.seen:
            return "RSTO"
        if "rR" in self.seen:
            return "RSTR"
        return "SF" if {"oF", "rF"} <= self.seen else "S1"

    def build(self) -> Flow:
        first = self.first
        return Flow(
            first.src,
            first.dst,
            first.sport,
            first.dport,
            first.protocol,
            first.time,
            self.last,
            self.packets,
            self.orig_bytes,
            self.resp_bytes,
            self.state(),
            first.label,
            self.payload,
        )


def flows(traffic: Traffic) -> tuple[Flow, ...]:
    """Group a trace into connections and classify each one.

    The originator is the sender of a flow's first packet. Packets with the
    same protocol and the same pair of ``(address, port)`` endpoints, in
    either direction, belong to one flow.

    Parameters
    ----------
    traffic : Traffic

    Returns
    -------
    tuple of Flow
        Ordered by start time.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> scan = network.scan_traffic("198.51.100.7", ["203.0.113.10"], [22, 80],
    ...                             open_ports=[80], seed=1)
    >>> sorted((flow.resp_port, flow.state) for flow in detection.flows(scan))
    [(22, 'REJ'), (80, 'RSTO')]
    """
    check_traffic(traffic)
    builders: dict[tuple[str, frozenset[tuple[str, int]]], _Builder] = {}
    for packet in traffic.packets:
        key = (packet.protocol, frozenset({(packet.src, packet.sport), (packet.dst, packet.dport)}))
        if key not in builders:
            builders[key] = _Builder(packet, packet.time)
        builders[key].add(packet)
    return tuple(builder.build() for builder in builders.values())
