"""Paxson's Bro: a monitor that turns packets into events and events into policy.

Bro (1998, now Zeek) separates mechanism from policy. An *event engine*
reduces the packet stream to protocol-level events (a connection was
attempted, rejected, established, an HTTP request was made), and a policy
script reacts to the events, raising *notices*. The classic policy counts,
per source, the distinct ``(host, port)`` pairs it failed to reach and
reports a port scan once the count crosses a threshold.
"""

from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import Alert, BroEvent, BroResult, Flow
from cybersecuritykit.detection.systems.flows import ESTABLISHED_STATES, flows
from cybersecuritykit.detection.utils.inputs import check_traffic
from cybersecuritykit.network.core.base import Traffic

__all__ = ["BRO_EVENTS", "bro"]

BRO_EVENTS = (
    "connection_attempt",
    "connection_rejected",
    "connection_established",
    "http_request",
    "dns_request",
    "connection_finished",
)
"""Event names raised by the event engine of :func:`bro`."""


def _events(flow: Flow) -> list[BroEvent]:
    if flow.state == "S0" and flow.protocol == "tcp":
        return [BroEvent(flow.start, "connection_attempt", flow)]
    if flow.state == "REJ":
        return [BroEvent(flow.start, "connection_rejected", flow)]
    events = []
    if flow.state in ESTABLISHED_STATES and flow.protocol == "tcp":
        events.append(BroEvent(flow.start, "connection_established", flow))
    if flow.payload.startswith(b"GET "):
        uri = flow.payload[4:].split(b" ", 1)[0].decode("ascii", "replace")
        events.append(BroEvent(flow.start, "http_request", flow, uri))
    if flow.protocol == "udp" and flow.resp_port == 53:
        events.append(BroEvent(flow.start, "dns_request", flow))
    if flow.state == "SF" and flow.protocol == "tcp":
        events.append(BroEvent(flow.end, "connection_finished", flow))
    return events


def bro(traffic: Traffic, *, scan_threshold: int = 20, hot_uris: Iterable[str] = ()) -> BroResult:
    """Run the event engine and a scan-and-hot-URI policy over a trace.

    Parameters
    ----------
    traffic : Traffic
    scan_threshold : int, optional
        Distinct ``(host, port)`` pairs a source must fail to reach (an
        unanswered or rejected TCP attempt) before a ``PortScan`` notice.
    hot_uris : iterable of str, optional
        Substrings of an HTTP request URI that raise a ``HotURI`` notice.

    Returns
    -------
    BroResult
        Notices are :class:`~cybersecuritykit.detection.core.base.Alert`
        records from sensor ``"bro"``, at most one ``PortScan`` per source.

    References
    ----------
    V. Paxson, "Bro: a system for detecting network intruders in real-time",
    *Computer Networks* 31(23-24), 2435-2463, 1999 (first presented at the
    7th USENIX Security Symposium, 1998).

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> scan = network.scan_traffic("198.51.100.7", ["203.0.113.10"], range(1, 31), seed=1)
    >>> result = detection.bro(scan, scan_threshold=20)
    >>> [(alert.src, alert.kind) for alert in result.notices]
    [('198.51.100.7', 'PortScan')]
    """
    check_traffic(traffic)
    _validation.integer(scan_threshold, "scan_threshold", minimum=1)
    hot = tuple(hot_uris)
    for uri in hot:
        if not isinstance(uri, str) or not uri:
            raise TypeError("hot_uris must hold non-empty strings")
    connections = flows(traffic)
    events = sorted(
        (event for flow in connections for event in _events(flow)), key=lambda e: e.time
    )
    notices = []
    failed: dict[str, set[tuple[str, int]]] = {}
    for event in events:
        flow = event.flow
        if event.name in ("connection_attempt", "connection_rejected"):
            pairs = failed.setdefault(flow.orig, set())
            before = len(pairs)
            pairs.add((flow.resp, flow.resp_port))
            if before < scan_threshold <= len(pairs):
                notices.append(
                    Alert(
                        event.time,
                        flow.orig,
                        flow.resp,
                        flow.resp_port,
                        "PortScan",
                        "bro",
                        flow.label,
                    )
                )
        elif event.name == "http_request" and any(uri in event.detail for uri in hot):
            notices.append(
                Alert(event.time, flow.orig, flow.resp, flow.resp_port, "HotURI", "bro", flow.label)
            )
    return BroResult(connections, tuple(events), tuple(notices))
