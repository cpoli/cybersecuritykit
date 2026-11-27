"""The Dyn DDoS of 2016 and capacity planning for an anycast DNS service.

On 21 October 2016 the managed DNS provider Dyn was flooded in three waves
by the Mirai botnet, made of Internet-of-Things devices (cameras, video
recorders, routers) that still had factory passwords. Sites whose
authoritative name servers sat only at Dyn could not be resolved for hours,
which took down, for many users, a long list of large services. Each bot
sent ordinary-looking DNS queries, so filtering was hard, and resolvers whose
lookups failed sent them again, adding legitimate load just when capacity
was short.

The model is a provider with :math:`m` anycast sites of capacity :math:`c`
queries per second each, an attack load :math:`A` and a legitimate load
:math:`L`. When the offered load exceeds :math:`C = mc`, every query is
answered with the same probability :math:`s`, and a resolver retries a
failed lookup up to :math:`r` times, so with :math:`f = 1 - s`

.. math::

    s = \\min\\left(1, \\frac{C}{A + L \\sum_{i=0}^{r} f^{i}}\\right), \\qquad
    \\Pr[\\text{lookup resolves}] = 1 - f^{\\,r+1}.

:func:`ddos_capacity` solves this by fixed-point iteration from :math:`s = 1`,
which converges to the largest solution. The defences it shows are capacity
(more sites), and fewer retries. Real anycast spreads a botnet unevenly over
sites, and real providers also filter and rate-limit; the model has neither.

References
----------
M. Antonakakis et al., "Understanding the Mirai botnet", 26th USENIX
Security Symposium, 2017.
"""

import math

from cybersecuritykit import _validation
from cybersecuritykit.network.core.base import DdosResult

__all__ = ["ddos_capacity"]


def ddos_capacity(
    *,
    bots: int = 100_000,
    rate_per_bot: float = 20.0,
    legit: float = 200_000.0,
    site_capacity: float = 200_000.0,
    sites: int = 5,
    retries: int = 3,
) -> DdosResult:
    """Steady-state service of an anycast DNS provider under a botnet flood.

    Parameters
    ----------
    bots : int, optional
        Bots in the flood.
    rate_per_bot : float, optional
        Queries per second each bot sends.
    legit : float, optional
        Legitimate queries per second before retries.
    site_capacity : float, optional
        Queries per second one site can answer.
    sites : int, optional
        Anycast sites, at least 1.
    retries : int, optional
        Times a resolver retries a failed lookup.

    Returns
    -------
    DdosResult

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> result = network.ddos_capacity()
    >>> round(result.resolved, 2), result.sites_needed
    (0.88, 11)
    """
    _validation.integer(bots, "bots")
    _validation.positive(rate_per_bot, "rate_per_bot")
    _validation.positive(legit, "legit")
    _validation.positive(site_capacity, "site_capacity")
    _validation.integer(sites, "sites", 1)
    _validation.integer(retries, "retries")
    attack = bots * rate_per_bot
    capacity = sites * site_capacity

    def load(s: float) -> float:
        f = 1.0 - s
        return legit * sum(f**i for i in range(retries + 1))

    s = 1.0
    while True:
        new = min(1.0, capacity / (attack + load(s)))
        if abs(new - s) < 1e-13:
            break
        s = new
    s = new
    legit_load = load(s)
    return DdosResult(
        attack=attack,
        legit=legit,
        legit_load=legit_load,
        capacity=capacity,
        served=s,
        resolved=1.0 - (1.0 - s) ** (retries + 1),
        retry_multiplier=legit_load / legit,
        sites_needed=math.ceil((attack + legit) / site_capacity),
    )
