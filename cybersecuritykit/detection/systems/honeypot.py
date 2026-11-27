"""Decoy hosts: Stoll's lesson that any touch of bait is suspicious.

Clifford Stoll (1988) tracked an intruder through the Lawrence Berkeley
Laboratory's systems for a year and, to hold him on the line long enough
for a trace, baited him with a fictitious project's files that no
legitimate user had reason to open. A honeypot generalizes the trick: a
host that serves nobody has no false alarms from legitimate traffic, so
every packet sent to it deserves a look.
"""

from collections.abc import Iterable

from cybersecuritykit.detection.core.base import Alert, HoneypotResult
from cybersecuritykit.detection.systems.flows import flows
from cybersecuritykit.detection.systems.roc import confusion
from cybersecuritykit.detection.utils.inputs import check_traffic
from cybersecuritykit.network.core.base import Traffic
from cybersecuritykit.network.utils.addresses import check_address

__all__ = ["honeypot"]


def honeypot(traffic: Traffic, decoys: Iterable[str]) -> HoneypotResult:
    """Watch decoy addresses and flag every source that touches one.

    Parameters
    ----------
    traffic : Traffic
    decoys : iterable of str
        Addresses on which no legitimate service runs; at least one.

    Returns
    -------
    HoneypotResult
        Confusion is over the hosts that originated a connection, decoys
        excluded; a host is an attacker if any connection it opened is not benign.

    References
    ----------
    C. Stoll, "Stalking the wily hacker", *Communications of the ACM*
    31(5), 484-497, 1988.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> normal = network.benign_traffic(20.0, 2.0, seed=1)
    >>> targets = [network.host_address(2, i) for i in range(1, 60)]
    >>> scan = network.scan_traffic("198.51.100.7", targets, [22], start=5.0, seed=2)
    >>> result = detection.honeypot(network.merge_traffic(normal, scan), ["203.0.113.44"])
    >>> result.sources, result.confusion.fp
    (('198.51.100.7',), 0)
    """
    check_traffic(traffic)
    watched = tuple(decoys)
    for decoy in watched:
        check_address(decoy, "decoys")
    if not watched:
        raise ValueError("decoys must not be empty")
    decoy_set = set(watched)
    alerts = []
    attacker: dict[str, bool] = {}
    for flow in flows(traffic):
        if flow.orig not in decoy_set:
            attacker[flow.orig] = attacker.get(flow.orig, False) or flow.is_attack
    for packet in traffic.packets:
        if packet.dst in decoy_set and packet.src not in decoy_set:
            alerts.append(
                Alert(
                    packet.time,
                    packet.src,
                    packet.dst,
                    packet.dport,
                    "decoy_contact",
                    "honeypot",
                    packet.label,
                )
            )
    sources = tuple(sorted({alert.src for alert in alerts}))
    hosts = sorted(attacker)
    return HoneypotResult(
        watched,
        tuple(alerts),
        sources,
        confusion([host in sources for host in hosts], [attacker[host] for host in hosts]),
    )
