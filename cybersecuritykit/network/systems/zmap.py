"""ZMap: Internet-wide scanning in under an hour (2013).

Nmap keeps state for every probe it has in flight and waits for timeouts, so
a scan of all of IPv4 took weeks. ZMap (Durumeric, Wustrow and Halderman,
2013) sends one probe per target as fast as the link allows and keeps no
per-target state: replies are matched by a keyed MAC of the destination
written into the probe's header fields. To avoid hammering one network at a
time it visits addresses in a pseudorandom order that needs only two
integers of state, by walking the cyclic multiplicative group modulo the
prime :math:`p = 2^{32} + 15`:

.. math::

    x_{k+1} = g \\, x_k \\bmod p, \\qquad
    T = \\frac{N \\cdot \\text{ports}}{r}, \\quad
    r_{\\text{GbE}} = \\frac{10^9}{84 \\cdot 8} \\approx 1.488 \\times 10^6\\ \\text{pps},

where :math:`g` is a random primitive root, so :math:`x_k` visits every
element of :math:`\\{1, \\ldots, p-1\\}` once, and values above the address
space are skipped. A minimum Ethernet frame takes 84 bytes on the wire with
preamble and inter-frame gap, which sets the gigabit line rate :math:`r`.

The teaching version permutes a documentation prefix with the smallest prime
above its size and only computes scan times; it sends nothing.

References
----------
Z. Durumeric, E. Wustrow and J. A. Halderman, "ZMap: fast Internet-wide
scanning and its security applications", 22nd USENIX Security Symposium,
2013, pp. 605-620.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import ScanEstimate, ScanOrder
from cybersecuritykit.network.utils.addresses import check_prefix

__all__ = ["GIGABIT_LINE_RATE", "cyclic_scan_order", "internet_scan_time", "scan_prime"]

GIGABIT_LINE_RATE = 1e9 / (84 * 8)
"""Minimum-size Ethernet frames per second on a 1 Gb/s link (84 bytes each on the wire)."""


def _prime_factors(n: int) -> list[int]:
    factors, d = [], 2
    while d * d <= n:
        if n % d == 0:
            factors.append(d)
            while n % d == 0:
                n //= d
        d += 1
    if n > 1:
        factors.append(n)
    return factors


def scan_prime(n: int) -> int:
    """The smallest prime above ``n``: the modulus of a scan over ``n`` addresses.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.scan_prime(2**32) - 2**32
    15
    """
    _validation.integer(n, "n", 1)
    p = n + 1
    while _prime_factors(p) != [p]:
        p += 1
    return p


def cyclic_scan_order(prefix: str = "198.51.100.0/24", *, seed: int = DEFAULT_SEED) -> ScanOrder:
    """Order every address of ``prefix`` by walking a cyclic group from a random start.

    Parameters
    ----------
    prefix : str, optional
        A prefix inside an RFC 5737 block.
    seed : int, optional
        Seed of the generator and start.

    Returns
    -------
    ScanOrder
        The permutation and the group parameters behind it.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> order = network.cyclic_scan_order("192.0.2.0/30", seed=1)
    >>> order.prime, sorted(order.addresses)
    (5, ['192.0.2.0', '192.0.2.1', '192.0.2.2', '192.0.2.3'])
    """
    network = check_prefix(prefix)
    _validation.seed(seed)
    rng = random.Random(seed)
    n = network.num_addresses
    p = scan_prime(n)
    factors = _prime_factors(p - 1)
    while True:
        g = rng.randrange(1, p)
        if all(pow(g, (p - 1) // q, p) != 1 for q in factors):
            break
    start = rng.randrange(1, n + 1)
    addresses, x = [], start
    for _ in range(p - 1):
        if x <= n:
            addresses.append(str(network.network_address + (x - 1)))
        x = x * g % p
    return ScanOrder(str(network), p, g, start, tuple(addresses))


def internet_scan_time(
    *, targets: int = 2**32, ports: int = 1, rate: float = GIGABIT_LINE_RATE
) -> ScanEstimate:
    """Time to send one probe to each of ``targets`` addresses on ``ports`` ports.

    Parameters
    ----------
    targets : int, optional
        Addresses to probe; the default is all of IPv4.
    ports : int, optional
        Ports per address.
    rate : float, optional
        Probes per second; the default is gigabit line rate.

    Returns
    -------
    ScanEstimate
        The probe count and the seconds it takes.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> round(network.internet_scan_time().seconds / 60)
    48
    """
    _validation.integer(targets, "targets", 1)
    _validation.integer(ports, "ports", 1)
    _validation.positive(rate, "rate")
    probes = targets * ports
    return ScanEstimate(targets, ports, rate, probes, probes / rate)
