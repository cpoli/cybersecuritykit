"""First-match packet filtering, stateless and stateful (Cheswick and Bellovin, 1994).

A packet filter walks an ordered rule list and applies the first rule that
matches; if none does, it applies a default, and the safe default is deny.
Stateless filters cannot tell a reply from a forgery, so they admit inbound
TCP packets with the ACK bit set on the theory that they belong to
connections opened from inside. Cheswick and Bellovin's *Firewalls and
Internet Security* describes this "established" test and its weakness: an
attacker's lone ACK passes it too. A stateful filter remembers the SYNs it let
out and admits only packets of those connections.

References
----------
W. R. Cheswick and S. M. Bellovin, *Firewalls and Internet Security:
Repelling the Wily Hacker*, Addison-Wesley, 1994.
"""

from collections.abc import Sequence

from cybersecuritykit.network.core.base import (
    FIREWALL_ACTIONS,
    FilterResult,
    FirewallRule,
    Packet,
)

__all__ = ["filter_packets"]


def filter_packets(
    rules: Sequence[FirewallRule],
    packets: Sequence[Packet],
    *,
    default: str = "deny",
    stateful: bool = False,
) -> FilterResult:
    """Decide every packet with a first-match rule list.

    Parameters
    ----------
    rules : sequence of FirewallRule
        Checked in order.
    packets : sequence of Packet
        Processed in order.
    default : str, optional
        The action when no rule matches.
    stateful : bool, optional
        Track TCP connections opened by an allowed SYN and admit their
        packets in both directions before consulting the rules; rules with
        ``established=True`` then never match on their own.

    Returns
    -------
    FilterResult
        The decision and deciding rule for each packet.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> rule = network.FirewallRule("allow", "tcp", dst="192.0.2.0/24", established=True)
    >>> ack = network.Packet(0.0, "198.51.100.66", "192.0.2.10", "tcp", 4444, 22, "A")
    >>> network.filter_packets([rule], [ack]).decisions
    ('allow',)
    >>> network.filter_packets([rule], [ack], stateful=True).decisions
    ('deny',)
    """
    if default not in FIREWALL_ACTIONS:
        raise ValueError(f"default must be one of {FIREWALL_ACTIONS}")
    if not all(isinstance(rule, FirewallRule) for rule in rules):
        raise TypeError("rules must be FirewallRule instances")
    if not all(isinstance(packet, Packet) for packet in packets):
        raise TypeError("packets must be Packet instances")
    connections: set[tuple[str, int, str, int]] = set()
    decisions: list[str] = []
    matched: list[int | None] = []
    for packet in packets:
        key = (packet.src, packet.sport, packet.dst, packet.dport)
        reverse = (packet.dst, packet.dport, packet.src, packet.sport)
        if stateful and packet.protocol == "tcp" and (key in connections or reverse in connections):
            decisions.append("allow")
            matched.append(None)
            continue
        action, index = default, None
        for i, rule in enumerate(rules):
            if (not stateful or not rule.established) and rule.matches(packet):
                action, index = rule.action, i
                break
        if stateful and action == "allow" and packet.protocol == "tcp" and packet.flags == "S":
            connections.add(key)
        decisions.append(action)
        matched.append(index)
    allowed = decisions.count("allow")
    return FilterResult(tuple(decisions), tuple(matched), allowed, len(decisions) - allowed)
