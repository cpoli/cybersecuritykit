"""IP traceback by probabilistic packet marking (2000).

A flood with forged source addresses hides where it comes from, but every
packet still crosses the same routers. Savage, Wetherall, Karlin and
Anderson proposed that each router, with small probability :math:`p`, write
its own identity into a rarely used header field of the packet it forwards.
In *edge sampling* the mark has three fields, ``start``, ``end`` and
``distance``: a router that marks writes ``start`` and resets ``distance`` to
zero; the next router, seeing distance zero, writes itself as ``end``; every
router increments ``distance``. The victim sorts the edges it has received by
distance and chains them into the path. A mark from the router :math:`k`
hops away survives with probability :math:`p(1-p)^k`, so the farthest router
is the rarest coupon. Savage et al. estimate the expected number of packets
the victim needs as

.. math::

    E[X] < \\frac{\\ln d}{p(1-p)^{d-1}}.

That is the coupon-collector argument with :math:`\\ln d` standing in for the
harmonic number :math:`H_d = 1 + 1/2 + \\cdots + 1/d`; with :math:`H_d` it is
a strict bound, and :func:`marking_bound` returns the paper's form.

The teaching version keeps marks as Python tuples rather than squeezing them
into the 16-bit IP identification field, and models one attacker on one path.

References
----------
S. Savage, D. Wetherall, A. Karlin and T. Anderson, "Practical network
support for IP traceback", Proc. ACM SIGCOMM 2000, pp. 295-306.
"""

import math
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import MarkingResult
from cybersecuritykit.network.utils.addresses import host_address

__all__ = ["marking_bound", "packet_marking"]


def _check_p(p: float) -> None:
    _validation.probability(p, "p")
    if not 0 < p < 1:
        raise ValueError("p must lie strictly between 0 and 1")


def marking_bound(d: int, p: float) -> float:
    """Savage et al.'s bound on the packets needed to rebuild a ``d``-hop path.

    Parameters
    ----------
    d : int
        Path length in routers, at least 1.
    p : float
        Marking probability, strictly between 0 and 1.

    Returns
    -------
    float
        :math:`\\ln d / (p(1-p)^{d-1})`.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> round(network.marking_bound(10, 0.1), 1)
    59.4
    """
    _validation.integer(d, "d", 1)
    _check_p(p)
    return math.log(d) / (p * (1 - p) ** (d - 1))


def packet_marking(
    *,
    path_length: int = 10,
    p: float = 0.04,
    max_packets: int = 1_000_000,
    stop_when_complete: bool = True,
    seed: int = DEFAULT_SEED,
) -> MarkingResult:
    """Send attack packets down a path of marking routers and trace them back.

    Routers sit at 198.51.100.1 (next to the victim) out to
    198.51.100.\\ ``path_length`` (next to the attacker).

    Parameters
    ----------
    path_length : int, optional
        Routers on the path, 1 to 254.
    p : float, optional
        Each router's marking probability, strictly between 0 and 1.
    max_packets : int, optional
        Packets the attacker sends at most, at least 1.
    stop_when_complete : bool, optional
        Stop as soon as the victim can rebuild the whole path.
    seed : int, optional
        Seed of the routers' coin flips.

    Returns
    -------
    MarkingResult
        The packets received, mark counts by distance and the rebuilt path.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.packet_marking(path_length=3, p=0.3, seed=1).path
    ('198.51.100.3', '198.51.100.2', '198.51.100.1')
    """
    _validation.integer(path_length, "path_length", 1)
    if path_length > 254:
        raise ValueError("path_length must be at most 254")
    _check_p(p)
    _validation.integer(max_packets, "max_packets", 1)
    _validation.seed(seed)
    rng = random.Random(seed)
    routers = [host_address(1, k + 1) for k in range(path_length)]
    marks = [0] * path_length
    edges: dict[int, tuple[str, str | None]] = {}
    packets = 0
    while packets < max_packets:
        packets += 1
        start: str | None = None
        end: str | None = None
        distance = 0
        for k in range(path_length - 1, -1, -1):
            if rng.random() < p:
                start, end, distance = routers[k], None, 0
            elif start is not None:
                if distance == 0:
                    end = routers[k]
                distance += 1
        if start is not None:
            marks[distance] += 1
            edges[distance] = (start, end)
        if stop_when_complete and len(edges) == path_length:
            break
    chain: list[str] = []
    while len(chain) in edges:
        chain.append(edges[len(chain)][0])
    return MarkingResult(
        path_length, p, packets, tuple(marks), tuple(reversed(chain)), len(chain) == path_length
    )
