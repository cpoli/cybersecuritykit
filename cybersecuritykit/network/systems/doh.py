"""DNS over HTTPS (RFC 8484, 2018) and what an on-path observer still sees.

Classic DNS sends every query in the clear over UDP port 53, so anyone on the
path, a café's Wi-Fi or an ISP, reads the name of every site a user visits.
DNS over HTTPS (DoH), standardized by Hoffman and McManus in October 2018,
carries the same messages inside HTTPS to a resolver, and the observer sees
only TLS records to that resolver. The lookup is hidden; the visit is not:

* the TLS handshake to the site carries the name in the clear in its Server
  Name Indication (SNI) unless Encrypted Client Hello (ECH) hides it;
* the destination address remains, and a passive-DNS table maps it back to
  the site's name whenever the address serves no other site the user visits.

With :math:`V` the visited names and :math:`h(v)` the address serving
:math:`v`, the observer learns

.. math::

    \\text{learned} = \\begin{cases}
      V & \\text{plain DNS, or DoH without ECH}, \\\\
      \\{v \\in V : h^{-1}(h(v)) \\cap V = \\{v\\}\\} & \\text{DoH with ECH},
    \\end{cases}

so only shared hosting, many names behind one address as on a CDN, hides the
destination. The teaching version models names and addresses, not packets
or timing; real observers also fingerprint sites from sizes and timing of
encrypted traffic, which only makes the last case worse.

References
----------
P. Hoffman and P. McManus, "DNS queries over HTTPS (DoH)", RFC 8484,
October 2018.
E. Rescorla, K. Oku, N. Sullivan and C. A. Wood, "TLS Encrypted Client
Hello", IETF Internet-Draft draft-ietf-tls-esni.
"""

import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import DOH_TRANSPORTS, ObserverView
from cybersecuritykit.network.utils.addresses import check_name, host_address

__all__ = ["doh_observer"]


def doh_observer(
    names: Sequence[str],
    *,
    transport: str = "doh",
    ech: bool = False,
    hosts_per_address: int = 1,
    seed: int = DEFAULT_SEED,
) -> ObserverView:
    """What an on-path observer learns from a user visiting ``names`` in order.

    Parameters
    ----------
    names : sequence of str
        Visited names under ``.test``, repeats allowed.
    transport : str, optional
        ``"udp53"`` or ``"doh"``.
    ech : bool, optional
        Whether TLS Encrypted Client Hello hides the server name.
    hosts_per_address : int, optional
        Visited names served from each address in ``203.0.113.0/24``; the
        names are shuffled with ``seed`` and grouped.
    seed : int, optional
        Seed of the hosting assignment.

    Returns
    -------
    ObserverView

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> names = ["news.example.test", "bank.example.test"]
    >>> network.doh_observer(names).fraction
    1.0
    >>> network.doh_observer(names, ech=True, hosts_per_address=2).fraction
    0.0
    """
    if transport not in DOH_TRANSPORTS:
        raise ValueError(f"transport must be one of {DOH_TRANSPORTS}")
    _validation.integer(hosts_per_address, "hosts_per_address", 1)
    _validation.seed(seed)
    for name in names:
        check_name(name)
    visited = tuple(dict.fromkeys(names))
    if not visited:
        raise ValueError("names must not be empty")
    if len(visited) > 254 * hosts_per_address:
        raise ValueError("at most 254 addresses: visit fewer names or share addresses")
    shuffled = sorted(visited)
    random.Random(seed).shuffle(shuffled)
    hosting = {name: host_address(2, 1 + i // hosts_per_address) for i, name in enumerate(shuffled)}
    sharing: dict[str, int] = {}
    for address in hosting.values():
        sharing[address] = sharing.get(address, 0) + 1
    from_dns = visited if transport == "udp53" else ()
    from_sni = () if ech else visited
    from_address = tuple(v for v in visited if sharing[hosting[v]] == 1)
    learned = set(from_dns) | set(from_sni) | set(from_address)
    identified = tuple(v for v in visited if v in learned)
    return ObserverView(
        transport=transport,
        ech=ech,
        visited=visited,
        hosting=tuple(sorted(hosting.items())),
        from_dns=from_dns,
        from_sni=from_sni,
        from_address=from_address,
        identified=identified,
        fraction=len(identified) / len(visited),
    )
