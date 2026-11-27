"""Seeded synthetic traffic: benign sessions, a SYN flood and a port scan.

These generators are the stable interface that
:mod:`cybersecuritykit.detection` builds its datasets from. Each returns a
:class:`~cybersecuritykit.network.core.base.Traffic` whose packets carry a
ground-truth ``label`` (``"benign"``, ``"syn_flood"`` or ``"port_scan"``),
so a detector can be scored against it, and :func:`merge_traffic`
interleaves several traces into one.

Sessions arrive as a Poisson process. Clients sit in ``192.0.2.0/24``,
servers and the resolver ``203.0.113.53`` in ``203.0.113.0/24``, so every
address is an RFC 5737 documentation address and no trace can name a real
host. The traffic is a model of header fields, not a capture: nothing is
sent anywhere.
"""

import random
from collections.abc import Iterable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED, EXAMPLE_DOMAIN
from cybersecuritykit.network.core.base import Packet, Traffic
from cybersecuritykit.network.utils.addresses import (
    check_address,
    check_port,
    check_time,
    host_address,
)
from cybersecuritykit.network.utils.dns_wire import dns_query, dns_response

__all__ = ["benign_traffic", "merge_traffic", "scan_traffic", "syn_flood_traffic"]

RESOLVER = "203.0.113.53"
"""The simulated recursive resolver."""

_PATHS = (b"/", b"/index.html", b"/news", b"/about", b"/style.css")
_WEB_SHARE = 0.7


def _ephemeral(rng: random.Random) -> int:
    return rng.randrange(49152, 65536)


def _web_session(rng: random.Random, t: float, client: str, server: str) -> list[Packet]:
    rtt = rng.uniform(0.01, 0.05)
    port = _ephemeral(rng)
    c, s = rng.getrandbits(32), rng.getrandbits(32)
    path = rng.choice(_PATHS)
    request = b"GET " + path + b" HTTP/1.1\r\nHost: www." + EXAMPLE_DOMAIN.encode() + b"\r\n\r\n"
    length = rng.randrange(200, 1400)
    response = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % length + b"x" * length

    def up(dt: float, flags: str, seq: int, ack: int, payload: bytes = b"") -> Packet:
        return Packet(
            t + dt, client, server, "tcp", port, 80, flags, seq % 2**32, ack % 2**32, payload
        )

    def down(dt: float, flags: str, seq: int, ack: int, payload: bytes = b"") -> Packet:
        return Packet(
            t + dt, server, client, "tcp", 80, port, flags, seq % 2**32, ack % 2**32, payload
        )

    c1, s1 = c + 1, s + 1
    c2, s2 = c1 + len(request), s1 + len(response)
    return [
        up(0.0, "S", c, 0),
        down(rtt / 2, "SA", s, c1),
        up(rtt, "A", c1, s1),
        up(rtt + 0.001, "PA", c1, s1, request),
        down(1.5 * rtt + 0.005, "PA", s1, c2, response),
        up(2 * rtt + 0.006, "FA", c2, s2),
        down(2.5 * rtt + 0.006, "FA", s2, c2 + 1),
        up(3 * rtt + 0.006, "A", c2 + 1, s2 + 1),
    ]


def _dns_lookup(rng: random.Random, t: float, client: str) -> list[Packet]:
    rtt = rng.uniform(0.005, 0.03)
    port = _ephemeral(rng)
    txid = rng.getrandbits(16)
    name = "www." + EXAMPLE_DOMAIN
    return [
        Packet(t, client, RESOLVER, "udp", port, 53, payload=dns_query(txid, name)),
        Packet(
            t + rtt,
            RESOLVER,
            client,
            "udp",
            53,
            port,
            payload=dns_response(txid, name, ["203.0.113.10"]),
        ),
    ]


def benign_traffic(
    duration: float,
    rate: float,
    *,
    clients: int = 8,
    servers: int = 2,
    start: float = 0.0,
    seed: int = DEFAULT_SEED,
) -> Traffic:
    """Poisson web sessions and DNS lookups from a client subnet.

    Each session is, with probability 0.7, an HTTP fetch over TCP (three-way
    handshake, a ``GET`` with ``Host: www.example.test``, the response, and a
    FIN exchange) and otherwise a DNS lookup of ``www.example.test`` over
    UDP. Sessions that would end after the window are dropped whole, so every
    handshake in the trace is complete.

    Parameters
    ----------
    duration : float
        Window length in seconds.
    rate : float
        Mean sessions per second.
    clients : int, optional
        Client hosts ``192.0.2.10`` onwards, 1 to 200.
    servers : int, optional
        Web servers ``203.0.113.10`` onwards, 1 to 40.
    start : float, optional
        Start of the window.
    seed : int, optional
        Seed of the arrival process and the per-session choices.

    Returns
    -------
    Traffic
        Every packet labelled ``"benign"``.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> trace = network.benign_traffic(10.0, 2.0, seed=1)
    >>> trace.labels, trace.packets[0].src.startswith("192.0.2.")
    (('benign',), True)
    """
    _validation.positive(duration, "duration")
    _validation.positive(rate, "rate")
    _validation.integer(clients, "clients", minimum=1)
    _validation.integer(servers, "servers", minimum=1)
    check_time(start, "start")
    _validation.seed(seed)
    if clients > 200:
        raise ValueError("clients must be at most 200")
    if servers > 40:
        raise ValueError("servers must be at most 40")
    rng = random.Random(seed)
    end = start + duration
    packets: list[Packet] = []
    t = start + rng.expovariate(rate)
    while t < end:
        client = host_address(0, 10 + rng.randrange(clients))
        if rng.random() < _WEB_SHARE:
            session = _web_session(rng, t, client, host_address(2, 10 + rng.randrange(servers)))
        else:
            session = _dns_lookup(rng, t, client)
        if session[-1].time <= end:
            packets.extend(session)
        t += rng.expovariate(rate)
    packets.sort(key=lambda packet: packet.time)
    return Traffic(tuple(packets), start, end)


def _spoofed(rng: random.Random, victim: str) -> str:
    while True:
        address = host_address(rng.randrange(3), rng.randrange(1, 255))
        if address != victim:
            return address


def syn_flood_traffic(
    victim: str,
    *,
    start: float = 0.0,
    duration: float = 10.0,
    rate: float = 100.0,
    port: int = 80,
    responses: bool = True,
    seed: int = DEFAULT_SEED,
) -> Traffic:
    """Poisson SYNs from spoofed sources, and the victim's SYN-ACKs to them.

    The victim answers every SYN with a SYN-ACK to the forged source, the
    backscatter that Moore, Voelker and Savage measured in 2001; set
    ``responses=False`` to keep only the attacker's packets.

    Parameters
    ----------
    victim : str
        The flooded server.
    start, duration : float, optional
        The window, in seconds.
    rate : float, optional
        Mean SYNs per second.
    port : int, optional
        Destination port.
    responses : bool, optional
        Include the victim's SYN-ACKs.
    seed : int, optional
        Seed of arrivals, spoofed sources and sequence numbers.

    Returns
    -------
    Traffic
        Every packet labelled ``"syn_flood"``.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> flood = network.syn_flood_traffic("203.0.113.10", duration=1.0, rate=20.0, seed=1)
    >>> sorted({packet.flags for packet in flood.packets})
    ['S', 'SA']
    """
    check_address(victim, "victim")
    check_time(start, "start")
    _validation.positive(duration, "duration")
    _validation.positive(rate, "rate")
    check_port(port)
    _validation.seed(seed)
    rng = random.Random(seed)
    delay = 0.0005
    end = start + duration
    packets: list[Packet] = []
    t = start + rng.expovariate(rate)
    while t < end - delay:
        source = _spoofed(rng, victim)
        sport, seq = rng.randrange(1024, 65536), rng.getrandbits(32)
        packets.append(Packet(t, source, victim, "tcp", sport, port, "S", seq, label="syn_flood"))
        if responses:
            packets.append(
                Packet(
                    t + delay,
                    victim,
                    source,
                    "tcp",
                    port,
                    sport,
                    "SA",
                    rng.getrandbits(32),
                    (seq + 1) % 2**32,
                    label="syn_flood",
                )
            )
        t += rng.expovariate(rate)
    packets.sort(key=lambda packet: packet.time)
    return Traffic(tuple(packets), start, end)


def scan_traffic(
    scanner: str,
    targets: Sequence[str],
    ports: Iterable[int],
    *,
    open_ports: Iterable[int] = (),
    start: float = 0.0,
    rate: float = 100.0,
    seed: int = DEFAULT_SEED,
) -> Traffic:
    """A half-open SYN scan of every target and port, in shuffled order.

    Probes leave at a steady ``rate``. An open port answers SYN-ACK and the
    scanner resets it at once; a closed port answers RST-ACK. For the other
    scan types and a target that filters, see
    :func:`~cybersecuritykit.network.systems.scanning.port_scan`.

    Parameters
    ----------
    scanner : str
        The scanning host.
    targets : sequence of str
        Hosts to probe, at least one.
    ports : iterable of int
        Ports to probe on each target, at least one.
    open_ports : iterable of int, optional
        Ports that are open on every target.
    start : float, optional
        Time of the first probe.
    rate : float, optional
        Probes per second.
    seed : int, optional
        Seed of the probe order and sequence numbers.

    Returns
    -------
    Traffic
        Every packet labelled ``"port_scan"``.
    """
    check_address(scanner, "scanner")
    targets = list(targets)
    ports = list(ports)
    opened = set(open_ports)
    if not targets:
        raise ValueError("targets must not be empty")
    if not ports:
        raise ValueError("ports must not be empty")
    for target in targets:
        check_address(target, "target")
    for port in ports + sorted(opened):
        check_port(port)
    check_time(start, "start")
    _validation.positive(rate, "rate")
    _validation.seed(seed)
    rng = random.Random(seed)
    probes = [(target, port) for target in targets for port in ports]
    rng.shuffle(probes)
    rtt = 0.002
    packets: list[Packet] = []
    for i, (target, port) in enumerate(probes):
        t = start + i / rate
        sport, seq = rng.randrange(1024, 65536), rng.getrandbits(32)
        packets.append(Packet(t, scanner, target, "tcp", sport, port, "S", seq, label="port_scan"))
        if port in opened:
            packets.append(
                Packet(
                    t + rtt,
                    target,
                    scanner,
                    "tcp",
                    port,
                    sport,
                    "SA",
                    rng.getrandbits(32),
                    (seq + 1) % 2**32,
                    label="port_scan",
                )
            )
            packets.append(
                Packet(
                    t + 2 * rtt,
                    scanner,
                    target,
                    "tcp",
                    sport,
                    port,
                    "R",
                    (seq + 1) % 2**32,
                    label="port_scan",
                )
            )
        else:
            packets.append(
                Packet(
                    t + rtt,
                    target,
                    scanner,
                    "tcp",
                    port,
                    sport,
                    "RA",
                    0,
                    (seq + 1) % 2**32,
                    label="port_scan",
                )
            )
    packets.sort(key=lambda packet: packet.time)
    return Traffic(tuple(packets), start, start + len(probes) / rate + 2 * rtt)


def merge_traffic(*traffics: Traffic) -> Traffic:
    """Interleave traces by time over the union of their windows.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> a = network.benign_traffic(5.0, 1.0, seed=1)
    >>> b = network.syn_flood_traffic("203.0.113.10", duration=1.0, rate=10.0, seed=1)
    >>> network.merge_traffic(a, b).labels
    ('benign', 'syn_flood')
    """
    if not traffics:
        raise ValueError("merge_traffic needs at least one trace")
    packets = sorted(
        (packet for traffic in traffics for packet in traffic.packets),
        key=lambda packet: packet.time,
    )
    return Traffic(
        tuple(packets),
        min(traffic.start for traffic in traffics),
        max(traffic.end for traffic in traffics),
    )
