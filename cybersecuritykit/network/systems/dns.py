"""DNS cache poisoning and Kaminsky's attack (2008).

A caching resolver accepts the first answer that matches its outstanding
query: same name, same 16-bit transaction ID, back to the same source port.
An off-path attacker who triggers a lookup can flood the resolver with forged
answers, each guessing an ID, and wins a race with probability
:math:`s / S` for :math:`s` distinct guesses out of a space :math:`S`.
Before 2008 the defence was the TTL: once the real answer was cached, the
attacker had to wait for it to expire before the next race. Dan Kaminsky's
insight was to ask for names that do not exist, ``r1.example.test``,
``r2.example.test``, ..., each a fresh race, and to put the poison in the
forged answer's *authority* section, a referral that hands the whole zone to
the attacker's name server. Races are then limited only by how fast the
attacker can trigger queries, and the expected number is

.. math::

    E[\\text{races}] = \\frac{S}{s}, \\qquad S = 2^{16} \\text{ or }
    2^{16} \\cdot 64512 \\text{ with random source ports}.

The coordinated fix of July 2008 randomized source ports (RFC 5452), which
multiplies :math:`S` by about :math:`2^{16}`; DNSSEC removes the race
altogether. The teaching version draws each race's outcome from its exact
probability rather than building the forged packets.

References
----------
D. Kaminsky, "Black ops 2008: it's the end of the cache as we know it",
Black Hat USA, August 2008; CERT vulnerability note VU#800113, July 2008.
A. Hubert and R. van Mook, "Measures for making DNS more resilient against
forged answers", RFC 5452, January 2009.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED, EXAMPLE_DOMAIN
from cybersecuritykit.network.core.base import DNS_POISON_METHODS, DnsPoisonResult
from cybersecuritykit.network.utils.addresses import check_time

__all__ = ["EPHEMERAL_PORTS", "dns_cache_poisoning"]

EPHEMERAL_PORTS = 65536 - 1024
"""Source ports a randomizing resolver chooses from (1024 to 65535)."""


def dns_cache_poisoning(
    *,
    method: str = "kaminsky",
    spoofs: int = 100,
    randomize_ports: bool = False,
    ttl: float = 86400.0,
    query_rate: float = 10.0,
    duration: float = 3600.0,
    seed: int = DEFAULT_SEED,
) -> DnsPoisonResult:
    """Race forged DNS answers against a simulated resolver for ``duration`` seconds.

    Parameters
    ----------
    method : str, optional
        ``"classic"`` races once per ``ttl`` for ``www.example.test``;
        ``"kaminsky"`` races ``query_rate`` times a second on fresh names.
    spoofs : int, optional
        Distinct guesses per race, at least 1.
    randomize_ports : bool, optional
        Whether the resolver randomizes its source port (RFC 5452).
    ttl : float, optional
        Seconds the genuine answer stays cached.
    query_rate : float, optional
        Fresh queries per second the attacker can trigger.
    duration : float, optional
        How long the attacker keeps trying.
    seed : int, optional
        Seed of the race outcomes.

    Returns
    -------
    DnsPoisonResult
        Whether and when the attack won.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.dns_cache_poisoning(spoofs=256).expected_races
    256.0
    """
    if method not in DNS_POISON_METHODS:
        raise ValueError(f"method must be one of {DNS_POISON_METHODS}, got {method!r}")
    _validation.integer(spoofs, "spoofs", 1)
    _validation.positive(ttl, "ttl")
    _validation.positive(query_rate, "query_rate")
    check_time(duration, "duration")
    _validation.seed(seed)
    rng = random.Random(seed)
    space = 2**16 * (EPHEMERAL_PORTS if randomize_ports else 1)
    win = min(spoofs, space) / space
    interval = ttl if method == "classic" else 1 / query_rate
    races = int(duration / interval) + 1
    winner = next((i for i in range(1, races + 1) if rng.random() < win), None)
    when = None if winner is None else (winner - 1) * interval
    target = "www." + EXAMPLE_DOMAIN if method == "classic" else EXAMPLE_DOMAIN
    return DnsPoisonResult(
        method,
        randomize_ports,
        space,
        spoofs,
        races if winner is None else winner,
        winner is not None,
        winner,
        when,
        space / spoofs,
        target,
    )
