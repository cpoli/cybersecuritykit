"""RIP distance-vector updates and Bellovin's forged host route (1989).

RIP (RFC 1058) believes every response it hears: a router adds one hop to
each advertised metric and installs the route if it is new, shorter, or comes
from the neighbour it already uses. Bellovin (1989) pointed out that an
attacker on any attached network can therefore advertise a host route
(``/32``) to one server; longest-prefix match then sends that server's
traffic to the attacker while every other address still routes normally.
His suggested defence was skepticism: refuse host routes and routes to
networks the router is directly attached to.

References
----------
S. M. Bellovin, "Security problems in the TCP/IP protocol suite", ACM
SIGCOMM Computer Communication Review 19(2):32-48, April 1989.
C. Hedrick, "Routing Information Protocol", RFC 1058, June 1988.
"""

import ipaddress
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.network.core.base import RIP_INFINITY, RipUpdate, Route, RoutingTable
from cybersecuritykit.network.utils.addresses import check_address

__all__ = ["rip_update"]


def rip_update(
    table: RoutingTable,
    adverts: Sequence[tuple[str, int]],
    *,
    sender: str,
    skeptical: bool = False,
) -> RipUpdate:
    """Process one RIP response from neighbour ``sender``.

    Parameters
    ----------
    table : RoutingTable
        The receiving router's table.
    adverts : sequence of (str, int)
        ``(prefix, metric)`` pairs, metric 0 to 16.
    sender : str
        The neighbour that sent the response; it becomes the next hop.
    skeptical : bool, optional
        Refuse host routes and routes overlapping a connected network.

    Returns
    -------
    RipUpdate
        The new table and which adverts it accepted.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> table = network.RoutingTable(
    ...     (network.Route("203.0.113.0/24", "198.51.100.1", 2, "rip"),))
    >>> forged = network.rip_update(table, [("203.0.113.10/32", 0)], sender="198.51.100.66")
    >>> forged.table.lookup("203.0.113.10").next_hop
    '198.51.100.66'
    """
    if not isinstance(table, RoutingTable):
        raise TypeError("table must be a RoutingTable")
    check_address(sender, "sender")
    routes = {route.prefix: route for route in table.routes}
    connected = [
        ipaddress.IPv4Network(route.prefix)
        for route in table.routes
        if route.source == "connected"
    ]
    accepted: list[Route] = []
    rejected: list[Route] = []
    for advert in adverts:
        if len(advert) != 2:
            raise ValueError("each advert must be a (prefix, metric) pair")
        prefix, metric = advert
        _validation.integer(metric, "metric")
        if metric > RIP_INFINITY:
            raise ValueError(f"advertised metric must be at most {RIP_INFINITY}")
        candidate = Route(prefix, sender, min(metric + 1, RIP_INFINITY), "rip")
        network = ipaddress.IPv4Network(prefix)
        current = routes.get(prefix)
        if skeptical and (
            network.prefixlen == 32 or any(network.overlaps(net) for net in connected)
        ):
            rejected.append(candidate)
        elif current is None or current.next_hop == sender or candidate.metric < current.metric:
            routes[prefix] = candidate
            accepted.append(candidate)
        else:
            rejected.append(candidate)
    return RipUpdate(RoutingTable(tuple(routes.values())), tuple(accepted), tuple(rejected))
