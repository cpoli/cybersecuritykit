"""BGP prefix hijacking and route origin validation (2008).

BGP routers believe what their neighbours announce. Any autonomous system
can originate any prefix, and its neighbours pass the route on, each
prepending its own AS to the path. A router that hears two routes for the
same prefix picks the shorter AS path; a router that hears a route for a
*more specific* prefix forwards matching traffic along it whatever its
length, because forwarding uses the longest match. On 24 February 2008
Pakistan Telecom (AS17557), meaning to block YouTube at home, announced
208.65.153.0/24, inside YouTube's 208.65.152.0/22; its upstream passed it
on, and most of the Internet sent YouTube's traffic to Pakistan for about
two hours.

For an equal prefix the attacker wins the ASes nearer to it than to the
victim; for a more specific prefix it wins every AS the announcement reaches:

.. math::

    \\text{hijacked} = \\{x : d(x, \\text{attacker}) < d(x, \\text{victim})\\}
    \\quad\\text{or}\\quad \\{x : x \\text{ reachable from the attacker}\\}.

*Route origin validation* (RPKI, RFC 6811) lets an AS check a signed record
of which AS may originate a prefix, and drop, and so not propagate, routes
from any other origin. The teaching version runs shortest-path route
selection on an undirected graph of documentation ASNs (RFC 5398), with
ties going to the victim's route, the one heard first; it has no business
relationships (customer, peer, provider), no MED or local preference, and no
path validation (BGPsec).

References
----------
RIPE NCC, "YouTube hijacking: a RIPE NCC RIS case study", March 2008.
Y. Rekhter, T. Li and S. Hares, "A Border Gateway Protocol 4 (BGP-4)",
RFC 4271, January 2006.
P. Mohapatra et al., "BGP prefix origin validation", RFC 6811, January 2013.
"""

import random
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import AsGraph, HijackResult
from cybersecuritykit.network.utils.addresses import DOCUMENTATION_ASNS, check_prefix

__all__ = ["bgp_hijack", "random_as_graph"]


def random_as_graph(n: int = 16, *, extra_links: int = 8, seed: int = DEFAULT_SEED) -> AsGraph:
    """A connected random AS graph: a random tree plus ``extra_links`` more links.

    Parameters
    ----------
    n : int, optional
        Number of ASes, 2 to 32; they take the first ``n`` documentation ASNs.
    extra_links : int, optional
        Links added beyond the spanning tree.
    seed : int, optional
        Seed of the tree and the extra links.

    Returns
    -------
    AsGraph
        A graph with ``n - 1 + extra_links`` links.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> len(network.random_as_graph(5, extra_links=2, seed=1).links)
    6
    """
    _validation.integer(n, "n", 2)
    if n > len(DOCUMENTATION_ASNS):
        raise ValueError(f"n must be at most {len(DOCUMENTATION_ASNS)}")
    _validation.integer(extra_links, "extra_links")
    if extra_links > n * (n - 1) // 2 - (n - 1):
        raise ValueError("extra_links exceeds the links a simple graph can add")
    _validation.seed(seed)
    rng = random.Random(seed)
    asns = DOCUMENTATION_ASNS[:n]
    links = {(asns[rng.randrange(i)], asns[i]) for i in range(1, n)}
    spare = [(a, b) for i, a in enumerate(asns) for b in asns[i + 1 :] if (a, b) not in links]
    links.update(rng.sample(spare, extra_links))
    return AsGraph(asns, tuple(links))


def _routes(
    graph: AsGraph, origins: dict[int, int], victim: int, refuse: set[int]
) -> dict[int, int]:
    """Converged origin choice of every AS that hears a route.

    ``origins`` maps each originating AS to itself; ASes in ``refuse`` drop
    routes from any origin but ``victim``.
    """
    best: dict[int, tuple[int, int]] = {asn: (0, asn) for asn in origins}
    changed = True
    while changed:
        changed = False
        for asn in graph.asns:
            if asn in origins:
                continue
            options = [
                (best[n][0] + 1, best[n][1] != victim, best[n][1])
                for n in graph.neighbours(asn)
                if n in best and (best[n][1] == victim or asn not in refuse)
            ]
            if options:
                length, _, origin = min(options)
                if best.get(asn) != (length, origin):
                    best[asn] = (length, origin)
                    changed = True
    return {asn: origin for asn, (_, origin) in best.items()}


def bgp_hijack(
    graph: AsGraph,
    *,
    victim: int,
    attacker: int,
    prefix: str = "198.51.100.0/24",
    more_specific: bool = False,
    validators: Iterable[int] = (),
) -> HijackResult:
    """Let ``attacker`` announce ``victim``'s prefix and see where traffic goes.

    Parameters
    ----------
    graph : AsGraph
        The ASes and their links.
    victim, attacker : int
        The legitimate origin and the hijacker, two ASes of ``graph``.
    prefix : str, optional
        The victim's prefix, in an RFC 5737 block.
    more_specific : bool, optional
        Announce the first half of ``prefix`` (one bit longer) instead of
        ``prefix`` itself.
    validators : iterable of int, optional
        ASes that perform route origin validation and drop the attacker's
        route; the attacker cannot be one.

    Returns
    -------
    HijackResult
        Every AS's chosen origin and the share of the Internet hijacked.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> a, b, c = network.DOCUMENTATION_ASNS[:3]
    >>> graph = network.AsGraph((a, b, c), ((a, b), (b, c)))
    >>> network.bgp_hijack(graph, victim=a, attacker=c, more_specific=True).hijacked
    (64497,)
    """
    for name, asn in (("victim", victim), ("attacker", attacker)):
        if asn not in graph.asns:
            raise ValueError(f"{name} must be an AS of the graph")
    if victim == attacker:
        raise ValueError("victim and attacker must differ")
    refuse = set(validators)
    if not refuse <= set(graph.asns) or attacker in refuse:
        raise ValueError("validators must be ASes of the graph other than the attacker")
    network = check_prefix(prefix)
    if more_specific:
        if network.prefixlen == 32:
            raise ValueError("a /32 has no more specific prefix")
        announced = str(next(network.subnets()))
        legitimate = _routes(graph, {victim: victim}, victim, refuse)
        specific = _routes(graph, {attacker: attacker}, victim, refuse)
        routes = {**legitimate, **specific}
    else:
        announced = str(network)
        routes = _routes(graph, {victim: victim, attacker: attacker}, victim, refuse)
    others = [asn for asn in graph.asns if asn not in (victim, attacker)]
    hijacked = tuple(asn for asn in others if routes.get(asn) == attacker)
    return HijackResult(
        victim,
        attacker,
        announced,
        tuple(sorted(routes.items())),
        hijacked,
        len(hijacked) / len(others) if others else 0.0,
    )
