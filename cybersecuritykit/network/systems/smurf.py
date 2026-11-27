"""The Smurf attack: ICMP echo amplification through directed broadcast (1998).

An ICMP echo request sent to a network's broadcast address is answered by
every host on that network. If the router in front of the network forwards
such *directed broadcasts* from outside, an attacker who forges the victim's
address as the source turns one request into one reply per host, all aimed
at the victim. The ``smurf.c`` program did this in 1997, and CERT warned of
it in January 1998. The amplification factor is the number of hosts that
answer:

.. math::

    A = \\frac{\\text{reply bytes}}{\\text{request bytes}} = N_\\text{respond}.

RFC 2644 (1999) made dropping directed broadcasts the default for routers,
which closes the attack at the amplifier. The simulated amplifier network is
the RFC 5737 block 198.51.100.0/24.

References
----------
CERT Advisory CA-1998-01, "Smurf IP denial-of-service attacks", January 1998.
D. Senie, "Changing the default for directed broadcasts in routers",
RFC 2644, August 1999.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import Packet, SmurfResult, Traffic
from cybersecuritykit.network.utils.addresses import check_address, host_address

__all__ = ["AMPLIFIER_BROADCAST", "smurf_attack"]

AMPLIFIER_BROADCAST = "198.51.100.255"
"""The broadcast address of the simulated amplifier network, 198.51.100.0/24."""

_AMPLIFIER_PREFIX = "198.51.100."


def smurf_attack(
    *,
    hosts: int = 100,
    requests: int = 50,
    payload: int = 56,
    respond: float = 0.9,
    directed_broadcast: bool = True,
    victim: str = "192.0.2.10",
    rate: float = 10.0,
    seed: int = DEFAULT_SEED,
) -> SmurfResult:
    """Reflect spoofed echo requests off a broadcast network onto ``victim``.

    Parameters
    ----------
    hosts : int, optional
        Hosts on the amplifier network, 1 to 254.
    requests : int, optional
        Spoofed echo requests sent to :data:`AMPLIFIER_BROADCAST`, at least 1.
    payload : int, optional
        Echo payload bytes (``ping`` sends 56).
    respond : float, optional
        Probability that a host answers a given request.
    directed_broadcast : bool, optional
        Whether the amplifier's router forwards directed broadcasts; RFC 2644
        made ``False`` the default.
    victim : str, optional
        The forged source address, outside the amplifier network.
    rate : float, optional
        Requests per second.
    seed : int, optional
        Seed of which hosts answer and when.

    Returns
    -------
    SmurfResult
        Byte counts, the amplification factor and the trace.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.smurf_attack(hosts=30, requests=4, respond=1.0, seed=1).amplification
    30.0
    """
    _validation.integer(hosts, "hosts", 1)
    if hosts > 254:
        raise ValueError("hosts must be at most 254 on a /24")
    _validation.integer(requests, "requests", 1)
    _validation.integer(payload, "payload")
    _validation.probability(respond, "respond")
    check_address(victim, "victim")
    if victim.startswith(_AMPLIFIER_PREFIX):
        raise ValueError("victim must lie outside the amplifier network")
    _validation.positive(rate, "rate")
    _validation.seed(seed)
    rng = random.Random(seed)
    data = bytes(payload)
    amplifiers = [host_address(1, i) for i in range(1, hosts + 1)]
    packets: list[Packet] = []
    request_bytes = reply_bytes = replies = 0
    for i in range(requests):
        t = i / rate
        request = Packet(
            t, victim, AMPLIFIER_BROADCAST, "icmp", flags="echo", payload=data, label="smurf"
        )
        packets.append(request)
        request_bytes += request.size
        if not directed_broadcast:
            continue
        for amplifier in amplifiers:
            if rng.random() < respond:
                reply = Packet(
                    t + rng.uniform(0.001, 0.01),
                    amplifier,
                    victim,
                    "icmp",
                    flags="echo-reply",
                    payload=data,
                    label="smurf",
                )
                packets.append(reply)
                reply_bytes += reply.size
                replies += 1
    packets.sort(key=lambda packet: packet.time)
    traffic = Traffic(tuple(packets), 0.0, requests / rate + 0.01)
    return SmurfResult(
        directed_broadcast,
        requests,
        replies,
        request_bytes,
        reply_bytes,
        reply_bytes / request_bytes,
        traffic,
    )
