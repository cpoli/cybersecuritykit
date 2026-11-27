"""ARP and cache poisoning (RFC 826, 1982).

ARP maps an IPv4 address to an Ethernet address with no authentication at
all. RFC 826's packet-reception algorithm sets a *merge* flag: if the sender's
IP address is already in the table, its hardware address is overwritten,
whether or not the packet was addressed to this host; only then, if the
packet *is* for this host, is a new sender added. A forged reply that claims
the gateway's IP with the attacker's MAC therefore rewrites every listener's
entry, and the attacker sits in the middle until the real gateway speaks
again. Static entries are the classic defence.

References
----------
D. C. Plummer, "An Ethernet Address Resolution Protocol", RFC 826,
November 1982.
S. M. Bellovin, "Security problems in the TCP/IP protocol suite", ACM
SIGCOMM Computer Communication Review 19(2):32-48, April 1989.
"""

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import (
    ARP_POLICIES,
    ArpCache,
    ArpPacket,
    ArpPoisonResult,
)
from cybersecuritykit.network.utils.addresses import documentation_mac

__all__ = ["VICTIM", "GATEWAY", "ATTACKER_HOST", "arp_poison", "arp_receive"]

VICTIM = "192.0.2.10"
"""The host whose cache :func:`arp_poison` attacks."""

GATEWAY = "192.0.2.1"
"""The victim's default gateway."""

ATTACKER_HOST = "192.0.2.66"
"""The attacker on the same segment."""


def arp_receive(cache: ArpCache, packet: ArpPacket) -> ArpCache:
    """Apply RFC 826's reception algorithm and return the updated cache.

    Parameters
    ----------
    cache : ArpCache
        The receiving host's table.
    packet : ArpPacket
        The packet heard on the segment.

    Returns
    -------
    ArpCache
        A new cache; the input is unchanged.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> mac = network.documentation_mac
    >>> cache = network.ArpCache("192.0.2.10", (("192.0.2.1", mac(1)),))
    >>> forged = network.ArpPacket("reply", "192.0.2.1", mac(0x66), "192.0.2.10", mac(10))
    >>> network.arp_receive(cache, forged).resolve("192.0.2.1")
    '00:00:5e:00:53:66'
    """
    if not isinstance(cache, ArpCache):
        raise TypeError("cache must be an ArpCache")
    if not isinstance(packet, ArpPacket):
        raise TypeError("packet must be an ArpPacket")
    if cache.policy == "static":
        return cache
    table = dict(cache.entries)
    merged = packet.sender_ip in table
    if merged:
        table[packet.sender_ip] = packet.sender_mac
    if packet.target_ip == cache.owner and not merged:
        table[packet.sender_ip] = packet.sender_mac
    return ArpCache(cache.owner, tuple(table.items()), cache.policy)


def arp_poison(
    *,
    duration: float = 60.0,
    frame_rate: float = 5.0,
    refresh_interval: float = 30.0,
    poison_interval: float = 2.0,
    policy: str = "rfc826",
    seed: int = DEFAULT_SEED,
) -> ArpPoisonResult:
    """Simulate an attacker re-poisoning a victim's gateway entry.

    The victim sends frames to its gateway as a Poisson process. Every
    ``refresh_interval`` seconds the real gateway answers the victim's ARP
    request and restores the true entry; the attacker sends a forged reply
    every ``poison_interval`` seconds from a random phase.

    Parameters
    ----------
    duration, frame_rate, refresh_interval, poison_interval : float, optional
        Seconds, frames per second, and the two reply periods.
    policy : str, optional
        The victim's :data:`~cybersecuritykit.network.core.base.ARP_POLICIES` entry.
    seed : int, optional
        Seeds the frame times and the attacker's phase.

    Returns
    -------
    ArpPoisonResult
        How many frames reached the attacker.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.arp_poison(seed=1).fraction > 0.9
    True
    >>> network.arp_poison(policy="static", seed=1).intercepted
    0
    """
    for value, name in (
        (duration, "duration"),
        (frame_rate, "frame_rate"),
        (refresh_interval, "refresh_interval"),
        (poison_interval, "poison_interval"),
    ):
        _validation.positive(value, name)
    if policy not in ARP_POLICIES:
        raise ValueError(f"policy must be one of {ARP_POLICIES}")
    _validation.seed(seed)
    rng = random.Random(seed)
    true_mac, evil_mac = documentation_mac(1), documentation_mac(0x66)
    genuine = ArpPacket("reply", GATEWAY, true_mac, VICTIM, documentation_mac(10))
    forged = ArpPacket("reply", GATEWAY, evil_mac, VICTIM, documentation_mac(10))
    events: list[tuple[float, int, ArpPacket | None]] = []
    t = refresh_interval
    while t < duration:
        events.append((t, 0, genuine))
        t += refresh_interval
    t = rng.uniform(0, poison_interval)
    while t < duration:
        events.append((t, 1, forged))
        t += poison_interval
    t = rng.expovariate(frame_rate)
    while t < duration:
        events.append((t, 2, None))
        t += rng.expovariate(frame_rate)
    events.sort(key=lambda event: (event[0], event[1]))
    cache = ArpCache(VICTIM, ((GATEWAY, true_mac),), policy)
    frames = intercepted = 0
    for _, _, packet in events:
        if packet is not None:
            cache = arp_receive(cache, packet)
        else:
            frames += 1
            intercepted += cache.resolve(GATEWAY) == evil_mac
    fraction = intercepted / frames if frames else 0.0
    return ArpPoisonResult(policy, frames, intercepted, fraction, dict(cache.entries)[GATEWAY])
