"""Frozen packet, traffic and result dataclasses for :mod:`cybersecuritykit.network`.

A :class:`Packet` is a record of header fields, never bytes on a wire: there
is no socket anywhere in the package, and every address is checked to lie in
an RFC 5737 documentation block.
"""

import ipaddress
from dataclasses import dataclass

from cybersecuritykit import _validation
from cybersecuritykit.network.utils.addresses import (
    check_address,
    check_asn,
    check_mac,
    check_port,
    check_prefix,
    check_time,
)

__all__: list[str] = [
    "ANOMALY_KINDS",
    "ARP_OPS",
    "ARP_POLICIES",
    "DNS_POISON_METHODS",
    "DOH_TRANSPORTS",
    "FIREWALL_ACTIONS",
    "ICMP_TYPES",
    "PROTOCOLS",
    "RIP_INFINITY",
    "ROUTE_SOURCES",
    "SCAN_KINDS",
    "STACK_STYLES",
    "TCP_FLAGS",
    "AmplificationResult",
    "ArpCache",
    "ArpPacket",
    "ArpPoisonResult",
    "AsGraph",
    "BackscatterResult",
    "DdosResult",
    "DnsPoisonResult",
    "FilterResult",
    "FirewallRule",
    "HijackResult",
    "HostStack",
    "MarkingResult",
    "ObserverView",
    "Packet",
    "ReflectionResult",
    "RipUpdate",
    "Route",
    "RoutingTable",
    "RuleAnomaly",
    "ScanEstimate",
    "ScanOrder",
    "ScanResult",
    "SequencePredictionResult",
    "SmurfResult",
    "SynFloodResult",
    "Traffic",
]

PROTOCOLS = ("tcp", "udp", "icmp")
"""Transport protocols a simulated :class:`Packet` may carry."""

TCP_FLAGS = "FSRPAUEC"
"""TCP flag letters, in order FIN, SYN, RST, PSH, ACK, URG, ECE and CWR."""

ICMP_TYPES = ("echo", "echo-reply", "unreachable", "redirect")
"""ICMP message types the simulations use, carried in :attr:`Packet.flags`."""

_HEADER = {"tcp": 20, "udp": 8, "icmp": 8}


@dataclass(frozen=True)
class Packet:
    """One simulated IPv4 packet, as header fields.

    Attributes
    ----------
    time : float
        Seconds since the start of the simulation.
    src, dst : str
        Addresses in the RFC 5737 documentation blocks.
    protocol : str
        ``"tcp"``, ``"udp"`` or ``"icmp"``.
    sport, dport : int
        Ports, 0 to 65535; zero for ICMP.
    flags : str
        For TCP, a set of flag letters from :data:`TCP_FLAGS` such as ``"S"``
        or ``"SA"``; for ICMP, one of :data:`ICMP_TYPES`; empty for UDP.
    seq, ack : int
        TCP sequence and acknowledgment numbers, below :math:`2^{32}`.
    payload : bytes
        Application data.
    label : str
        Ground truth for detection: ``"benign"`` or the attack that sent it.
    """

    time: float
    src: str
    dst: str
    protocol: str
    sport: int = 0
    dport: int = 0
    flags: str = ""
    seq: int = 0
    ack: int = 0
    payload: bytes = b""
    label: str = "benign"

    def __post_init__(self) -> None:
        check_time(self.time)
        check_address(self.src, "src")
        check_address(self.dst, "dst")
        if self.protocol not in PROTOCOLS:
            raise ValueError(f"protocol must be one of {PROTOCOLS}")
        check_port(self.sport, "sport")
        check_port(self.dport, "dport")
        if self.protocol == "tcp":
            if any(f not in TCP_FLAGS for f in self.flags) or len(set(self.flags)) != len(
                self.flags
            ):
                raise ValueError(f"TCP flags must be distinct letters from {TCP_FLAGS!r}")
        elif self.protocol == "icmp":
            if self.flags not in ICMP_TYPES:
                raise ValueError(f"ICMP flags must be one of {ICMP_TYPES}")
        elif self.flags:
            raise ValueError("UDP packets carry no flags")
        for name in ("seq", "ack"):
            value = getattr(self, name)
            _validation.integer(value, name)
            if value >= 2**32:
                raise ValueError(f"{name} must be below 2**32")
        _validation.byte_string(self.payload, "payload")
        if not isinstance(self.label, str) or not self.label:
            raise ValueError("label must be a non-empty string")

    @property
    def size(self) -> int:
        """Bytes on the wire, a 20-byte IPv4 header plus the transport header and payload."""
        return 20 + _HEADER[self.protocol] + len(self.payload)


@dataclass(frozen=True)
class Traffic:
    """A time-ordered trace of simulated packets over the window ``[start, end]``.

    This is the interface :mod:`cybersecuritykit.detection` consumes; its
    fields are stable.

    Attributes
    ----------
    packets : tuple of Packet
        Sorted by :attr:`Packet.time`.
    start, end : float
        The observation window in seconds.
    """

    packets: tuple[Packet, ...]
    start: float
    end: float

    def __len__(self) -> int:
        return len(self.packets)

    @property
    def labels(self) -> tuple[str, ...]:
        """The distinct :attr:`Packet.label` values, sorted."""
        return tuple(sorted({packet.label for packet in self.packets}))

    def labelled(self, label: str) -> "Traffic":
        """The packets carrying ``label``, over the same window."""
        kept = tuple(packet for packet in self.packets if packet.label == label)
        return Traffic(kept, self.start, self.end)


@dataclass(frozen=True)
class SequencePredictionResult:
    """Outcome of Morris's blind TCP spoofing attack.

    Attributes
    ----------
    scheme : str
        The server's ISN generator.
    observed : int
        The ISN the attacker saw on its own connection.
    actual : int
        The ISN the server gave the forged connection.
    predictions : tuple of int
        The attacker's guesses, most likely first.
    guesses_used : int
        Blind ACKs sent before success or giving up.
    packets : int
        Packets the attacker sent: its own SYN and RST, the forged SYN, the ACKs.
    success : bool
        Whether a guess completed the forged handshake.
    reason : str
        ``"predicted"``, ``"no guess matched"`` or ``"reset by trusted host"``.
    """

    scheme: str
    observed: int
    actual: int
    predictions: tuple[int, ...]
    guesses_used: int
    packets: int
    success: bool
    reason: str


ROUTE_SOURCES = ("connected", "static", "rip")
"""Where a :class:`Route` came from."""

RIP_INFINITY = 16
"""The RIP metric that means unreachable (RFC 1058)."""


@dataclass(frozen=True)
class Route:
    """One routing-table entry.

    Attributes
    ----------
    prefix : str
        Destination network in CIDR form, inside an RFC 5737 block.
    next_hop : str
        The neighbour to forward to.
    metric : int
        Hop count, 0 to :data:`RIP_INFINITY`; 16 means unreachable.
    source : str
        One of :data:`ROUTE_SOURCES`.
    """

    prefix: str
    next_hop: str
    metric: int
    source: str = "rip"

    def __post_init__(self) -> None:
        check_prefix(self.prefix)
        check_address(self.next_hop, "next_hop")
        _validation.integer(self.metric, "metric")
        if self.metric > RIP_INFINITY:
            raise ValueError(f"metric must be at most {RIP_INFINITY}")
        if self.source not in ROUTE_SOURCES:
            raise ValueError(f"source must be one of {ROUTE_SOURCES}")


@dataclass(frozen=True)
class RoutingTable:
    """An immutable routing table with longest-prefix-match lookup.

    Attributes
    ----------
    routes : tuple of Route
        At most one route per prefix.
    """

    routes: tuple[Route, ...]

    def __post_init__(self) -> None:
        if not all(isinstance(route, Route) for route in self.routes):
            raise TypeError("routes must be Route instances")
        object.__setattr__(self, "routes", tuple(self.routes))

    def lookup(self, address: str) -> "Route | None":
        """The reachable route with the longest prefix containing ``address``, if any."""
        check_address(address)
        target = ipaddress.IPv4Address(address)
        best: Route | None = None
        best_length = -1
        for route in self.routes:
            network = ipaddress.IPv4Network(route.prefix)
            usable = route.metric < RIP_INFINITY and target in network
            if usable and network.prefixlen > best_length:
                best, best_length = route, network.prefixlen
        return best


@dataclass(frozen=True)
class RipUpdate:
    """A router's table after processing one RIP response.

    Attributes
    ----------
    table : RoutingTable
        The table after the update.
    accepted : tuple of Route
        Routes installed or changed, with the metric plus one.
    rejected : tuple of Route
        Advertised routes not installed, with the metric plus one.
    """

    table: RoutingTable
    accepted: tuple[Route, ...]
    rejected: tuple[Route, ...]


ARP_OPS = ("request", "reply")
"""ARP operation codes."""

ARP_POLICIES = ("rfc826", "static")
"""How an :class:`ArpCache` treats incoming packets."""

_UNKNOWN_MAC = "00:00:5e:00:53:00"


@dataclass(frozen=True)
class ArpPacket:
    """One simulated ARP packet on an Ethernet segment.

    Attributes
    ----------
    op : str
        ``"request"`` or ``"reply"``.
    sender_ip, target_ip : str
        Documentation addresses.
    sender_mac, target_mac : str
        RFC 7042 documentation MACs; a request's target MAC is unknown and
        defaults to ``00:00:5e:00:53:00``.
    """

    op: str
    sender_ip: str
    sender_mac: str
    target_ip: str
    target_mac: str = _UNKNOWN_MAC

    def __post_init__(self) -> None:
        if self.op not in ARP_OPS:
            raise ValueError(f"op must be one of {ARP_OPS}")
        check_address(self.sender_ip, "sender_ip")
        check_mac(self.sender_mac, "sender_mac")
        check_address(self.target_ip, "target_ip")
        check_mac(self.target_mac, "target_mac")


@dataclass(frozen=True)
class ArpCache:
    """A host's IP-to-MAC translation table.

    Attributes
    ----------
    owner : str
        The host's own IP address.
    entries : tuple of tuple of str
        ``(ip, mac)`` pairs, at most one per IP.
    policy : str
        ``"rfc826"`` merges every packet as RFC 826 prescribes; ``"static"``
        never changes the table.
    """

    owner: str
    entries: tuple[tuple[str, str], ...]
    policy: str = "rfc826"

    def __post_init__(self) -> None:
        check_address(self.owner, "owner")
        if self.policy not in ARP_POLICIES:
            raise ValueError(f"policy must be one of {ARP_POLICIES}")
        for entry in self.entries:
            if len(entry) != 2:
                raise ValueError("entries must be (ip, mac) pairs")
            check_address(entry[0], "entry ip")
            check_mac(entry[1], "entry mac")
        object.__setattr__(self, "entries", tuple(sorted(dict(self.entries).items())))

    def resolve(self, ip: str) -> "str | None":
        """The cached MAC for ``ip``, or ``None``."""
        return dict(self.entries).get(ip)


@dataclass(frozen=True)
class ArpPoisonResult:
    """Outcome of an ARP-spoofing man-in-the-middle run.

    Attributes
    ----------
    policy : str
        The victim's cache policy.
    frames : int
        Frames the victim sent to its gateway.
    intercepted : int
        Frames that went to the attacker's MAC instead.
    fraction : float
        ``intercepted / frames``.
    final_mac : str
        The MAC the victim held for the gateway at the end.
    """

    policy: str
    frames: int
    intercepted: int
    fraction: float
    final_mac: str


FIREWALL_ACTIONS = ("allow", "deny")
"""What a :class:`FirewallRule` does with a matching packet."""

ANOMALY_KINDS = ("shadowing", "correlation", "generalization", "redundancy")
"""The rule-pair anomalies of Al-Shaer and Hamed (2004)."""

_ALL_PORTS = (0, 65535)


def _port_range(value: tuple[int, int], name: str) -> None:
    if not isinstance(value, tuple) or len(value) != 2:
        raise TypeError(f"{name} must be a (low, high) pair of ports")
    check_port(value[0], name)
    check_port(value[1], name)
    if value[0] > value[1]:
        raise ValueError(f"{name} must have low <= high")


@dataclass(frozen=True)
class FirewallRule:
    """One packet-filter rule.

    Attributes
    ----------
    action : str
        ``"allow"`` or ``"deny"``.
    protocol : str
        ``"any"`` or one of :data:`PROTOCOLS`.
    src, dst : str
        ``"any"`` or a CIDR prefix inside an RFC 5737 block.
    sport, dport : tuple of int
        Inclusive port ranges; ICMP packets carry port 0.
    established : bool
        Match only TCP packets with ACK set: the stateless test for "a reply
        to a connection opened from inside", which a forged ACK also passes.
    name : str
        A label for reports.
    """

    action: str
    protocol: str = "any"
    src: str = "any"
    dst: str = "any"
    sport: tuple[int, int] = _ALL_PORTS
    dport: tuple[int, int] = _ALL_PORTS
    established: bool = False
    name: str = ""

    def __post_init__(self) -> None:
        if self.action not in FIREWALL_ACTIONS:
            raise ValueError(f"action must be one of {FIREWALL_ACTIONS}")
        if self.protocol != "any" and self.protocol not in PROTOCOLS:
            raise ValueError(f"protocol must be 'any' or one of {PROTOCOLS}")
        for name in ("src", "dst"):
            if getattr(self, name) != "any":
                check_prefix(getattr(self, name), name)
        _port_range(self.sport, "sport")
        _port_range(self.dport, "dport")
        if not isinstance(self.established, bool):
            raise TypeError("established must be a bool")
        if self.established and self.protocol not in ("any", "tcp"):
            raise ValueError("established applies to TCP only")

    def matches(self, packet: Packet) -> bool:
        """Whether ``packet`` satisfies every field of this rule (statelessly)."""
        if self.protocol not in ("any", packet.protocol):
            return False
        for prefix, address in ((self.src, packet.src), (self.dst, packet.dst)):
            if prefix != "any" and ipaddress.IPv4Address(address) not in ipaddress.IPv4Network(
                prefix
            ):
                return False
        if not self.sport[0] <= packet.sport <= self.sport[1]:
            return False
        if not self.dport[0] <= packet.dport <= self.dport[1]:
            return False
        return not self.established or (packet.protocol == "tcp" and "A" in packet.flags)


@dataclass(frozen=True)
class FilterResult:
    """A filter's verdict on a packet sequence.

    Attributes
    ----------
    decisions : tuple of str
        ``"allow"`` or ``"deny"`` per packet.
    matched : tuple of int or None
        Index of the rule that decided each packet, or ``None`` for the
        default action or the connection table.
    allowed, denied : int
        Totals.
    """

    decisions: tuple[str, ...]
    matched: tuple[int | None, ...]
    allowed: int
    denied: int


@dataclass(frozen=True)
class RuleAnomaly:
    """One anomaly between two rules of a first-match rule list.

    Attributes
    ----------
    kind : str
        One of :data:`ANOMALY_KINDS`.
    first, second : int
        Indices of the earlier and the later rule.
    """

    kind: str
    first: int
    second: int


@dataclass(frozen=True)
class SynFloodResult:
    """How a listening server fared under a SYN flood.

    Attributes
    ----------
    syncookies : bool
        Whether the server answered with SYN cookies once its backlog filled.
    legit_attempts, legit_served : int
        Genuine connection attempts and how many completed.
    success_rate : float
        ``legit_served / legit_attempts`` (1.0 when there were none).
    peak_backlog : int
        The most half-open connections held at once.
    cookies_sent : int
        SYN-ACKs that carried a cookie instead of creating state.
    """

    syncookies: bool
    legit_attempts: int
    legit_served: int
    success_rate: float
    peak_backlog: int
    cookies_sent: int


SCAN_KINDS = ("connect", "syn", "fin", "xmas", "null", "ack")
"""Port-scan techniques of :func:`~cybersecuritykit.network.systems.scanning.port_scan`."""

STACK_STYLES = ("rfc793", "windows")
"""How a simulated stack answers a segment that carries none of SYN, RST and ACK."""


@dataclass(frozen=True)
class HostStack:
    """A simulated TCP stack with a packet filter in front of it.

    Attributes
    ----------
    address : str
        The host, in an RFC 5737 documentation block.
    open_ports : tuple of int
        Ports with a listening service.
    filtered_ports : tuple of int
        Ports whose probes the filter drops silently.
    style : str
        ``"rfc793"`` drops a stray FIN, Xmas or null segment to an open port,
        as RFC 793 requires; ``"windows"`` answers every one with RST.
    """

    address: str
    open_ports: tuple[int, ...] = ()
    filtered_ports: tuple[int, ...] = ()
    style: str = "rfc793"

    def __post_init__(self) -> None:
        check_address(self.address, "address")
        for name in ("open_ports", "filtered_ports"):
            ports = tuple(getattr(self, name))
            for port in ports:
                check_port(port, name)
            object.__setattr__(self, name, tuple(sorted(set(ports))))
        if set(self.open_ports) & set(self.filtered_ports):
            raise ValueError("a port cannot be both open and filtered")
        if self.style not in STACK_STYLES:
            raise ValueError(f"style must be one of {STACK_STYLES}, got {self.style!r}")


@dataclass(frozen=True)
class ScanResult:
    """What a port scan concluded about each port.

    Attributes
    ----------
    kind : str
        The technique, one of :data:`SCAN_KINDS`.
    states : tuple of tuple
        Each probed port with its verdict: ``"open"``, ``"closed"``,
        ``"filtered"``, ``"open|filtered"`` or ``"unfiltered"``. Sorted by port.
    probes : int
        Probe segments sent.
    logged : int
        Connections the target's applications saw, and so could log.
    traffic : Traffic
        The probes and answers, labelled ``"port_scan"``.
    """

    kind: str
    states: tuple[tuple[int, str], ...]
    probes: int
    logged: int
    traffic: Traffic


@dataclass(frozen=True)
class SmurfResult:
    """The traffic a Smurf attack reflected onto its victim.

    Attributes
    ----------
    directed_broadcast : bool
        Whether the amplifier network's router forwarded directed broadcasts.
    requests, replies : int
        Spoofed echo requests sent and echo replies that reached the victim.
    request_bytes, reply_bytes : int
        Bytes the attacker sent and bytes the victim received.
    amplification : float
        ``reply_bytes / request_bytes``.
    traffic : Traffic
        The requests and replies, labelled ``"smurf"``.
    """

    directed_broadcast: bool
    requests: int
    replies: int
    request_bytes: int
    reply_bytes: int
    amplification: float
    traffic: Traffic


@dataclass(frozen=True)
class MarkingResult:
    """What a victim learned from edge-sampling marks.

    Attributes
    ----------
    path_length : int
        Routers between the attacker and the victim.
    p : float
        Each router's marking probability.
    packets : int
        Attack packets the victim received.
    marks : tuple of int
        Packets whose final mark came from the router ``k`` hops from the
        victim, for ``k = 0, 1, ...``.
    path : tuple of str
        The routers the victim could chain together from its nearest
        neighbour outward, listed from the attacker's end.
    complete : bool
        Whether ``path`` reaches all the way back to the attacker.
    """

    path_length: int
    p: float
    packets: int
    marks: tuple[int, ...]
    path: tuple[str, ...]
    complete: bool


@dataclass(frozen=True)
class BackscatterResult:
    """A network telescope's estimate of a spoofed flood it never saw directly.

    Attributes
    ----------
    attack_rate : float
        The true attack rate in packets per second.
    duration : float
        Seconds the telescope watched.
    telescope_bits : int
        The telescope covers one :math:`/k` of the IPv4 space, a fraction
        :math:`2^{-k}`.
    sent : int
        Attack packets the victim received.
    observed : int
        Victim replies that landed in the telescope.
    estimated_rate : float
        ``observed * 2**telescope_bits / duration``.
    relative_error : float
        ``|estimated_rate - attack_rate| / attack_rate``.
    """

    attack_rate: float
    duration: float
    telescope_bits: int
    sent: int
    observed: int
    estimated_rate: float
    relative_error: float


DNS_POISON_METHODS = ("classic", "kaminsky")
"""Attack styles of :func:`~cybersecuritykit.network.systems.dns.dns_cache_poisoning`."""


@dataclass(frozen=True)
class DnsPoisonResult:
    """The outcome of racing forged answers against a resolver's real one.

    Attributes
    ----------
    method : str
        One of :data:`DNS_POISON_METHODS`.
    randomize_ports : bool
        Whether the resolver picks a random source port per query.
    space : int
        Values an off-path attacker must guess: transaction IDs, times
        source ports when those are random.
    spoofs : int
        Forged answers per race.
    races : int
        Races the attacker ran.
    success : bool
        Whether a forged answer was accepted.
    races_to_success : int or None
        The race that won, counting from 1.
    time_to_success : float or None
        Seconds from the first race to the winning one.
    expected_races : float
        ``space / spoofs``, the mean of the geometric number of races.
    target : str
        What a win poisons: one name for the classic race, the whole zone
        for Kaminsky's forged referral.
    """

    method: str
    randomize_ports: bool
    space: int
    spoofs: int
    races: int
    success: bool
    races_to_success: int | None
    time_to_success: float | None
    expected_races: float
    target: str


@dataclass(frozen=True)
class AsGraph:
    """An undirected graph of autonomous systems with documentation ASNs.

    Attributes
    ----------
    asns : tuple of int
        The AS numbers, from the RFC 5398 documentation ranges, sorted.
    links : tuple of tuple
        Peering links, each with the lower ASN first, sorted.
    """

    asns: tuple[int, ...]
    links: tuple[tuple[int, int], ...]

    def __post_init__(self) -> None:
        asns = tuple(sorted(set(self.asns)))
        for asn in asns:
            check_asn(asn)
        if len(asns) < 2:
            raise ValueError("an AS graph needs at least two ASes")
        links = set()
        for link in self.links:
            if not isinstance(link, tuple) or len(link) != 2:
                raise ValueError("each link must be a pair of ASNs")
            a, b = link
            if a == b or a not in asns or b not in asns:
                raise ValueError(f"link {link} must join two different ASes of the graph")
            links.add((min(a, b), max(a, b)))
        object.__setattr__(self, "asns", asns)
        object.__setattr__(self, "links", tuple(sorted(links)))

    def neighbours(self, asn: int) -> tuple[int, ...]:
        """The ASes linked to ``asn``, sorted."""
        return tuple(sorted({b if a == asn else a for a, b in self.links if asn in (a, b)}))


@dataclass(frozen=True)
class HijackResult:
    """Where traffic for a victim's prefix went after a hijack announcement.

    Attributes
    ----------
    victim, attacker : int
        The legitimate and the hijacking origin AS.
    announced : str
        The prefix the attacker announced.
    routes : tuple of tuple
        Each AS with the origin its traffic reaches, sorted by AS.
    hijacked : tuple of int
        ASes other than the two origins whose traffic reaches the attacker.
    fraction : float
        ``len(hijacked)`` over the number of ASes other than the origins.
    """

    victim: int
    attacker: int
    announced: str
    routes: tuple[tuple[int, int], ...]
    hijacked: tuple[int, ...]
    fraction: float


@dataclass(frozen=True)
class ScanOrder:
    """A ZMap-style permutation of a prefix from a cyclic multiplicative group.

    Attributes
    ----------
    prefix : str
        The scanned prefix.
    prime : int
        The smallest prime above the prefix size; the group is the integers
        ``1`` to ``prime - 1`` under multiplication modulo ``prime``.
    generator : int
        The primitive root each step multiplies by.
    start : int
        The group element the scan starts from; element ``x`` is address
        ``x - 1`` of the prefix.
    addresses : tuple of str
        Every address of the prefix once, in scan order.
    """

    prefix: str
    prime: int
    generator: int
    start: int
    addresses: tuple[str, ...]


@dataclass(frozen=True)
class ScanEstimate:
    """How long a single-packet-per-probe scan takes at a given packet rate.

    Attributes
    ----------
    targets : int
        Addresses probed.
    ports : int
        Ports probed per address.
    rate : float
        Probes sent per second.
    probes : int
        ``targets * ports``.
    seconds : float
        ``probes / rate``.
    """

    targets: int
    ports: int
    rate: float
    probes: int
    seconds: float


@dataclass(frozen=True)
class AmplificationResult:
    """The bandwidth amplification factor of one request and its response.

    Attributes
    ----------
    protocol : str
        The UDP protocol the request uses.
    request_bytes : int
        UDP payload bytes of the request.
    response_bytes : int
        UDP payload bytes of every response packet together.
    factor : float
        ``response_bytes / request_bytes``, Rossow's BAF.
    """

    protocol: str
    request_bytes: int
    response_bytes: int
    factor: float


@dataclass(frozen=True)
class ReflectionResult:
    """What a reflection attack delivers to its victim.

    Attributes
    ----------
    protocol : str
        The abused protocol.
    factor : float
        Its bandwidth amplification factor.
    uplink : float
        Bits per second of spoofed requests the attacker sends.
    reflectors : int
        Amplifiers the requests are spread over.
    per_reflector : float
        Bits per second each amplifier sends the victim.
    victim_bandwidth : float
        ``uplink * factor``, bits per second arriving at the victim.
    """

    protocol: str
    factor: float
    uplink: float
    reflectors: int
    per_reflector: float
    victim_bandwidth: float


@dataclass(frozen=True)
class DdosResult:
    """Steady state of an anycast DNS service under a flood, with resolver retries.

    Attributes
    ----------
    attack : float
        Attack queries per second (bots times queries per bot).
    legit : float
        Legitimate queries per second before retries.
    legit_load : float
        Legitimate queries per second including retries.
    capacity : float
        Queries per second all sites can answer together.
    served : float
        Fraction of queries answered, the same for attack and legitimate ones.
    resolved : float
        Fraction of legitimate lookups that succeed within the retries.
    retry_multiplier : float
        ``legit_load / legit``.
    sites_needed : int
        Sites needed to answer every query, retries included, at the
        no-retry load ``attack + legit``.
    """

    attack: float
    legit: float
    legit_load: float
    capacity: float
    served: float
    resolved: float
    retry_multiplier: float
    sites_needed: int


DOH_TRANSPORTS = ("udp53", "doh")
"""DNS transports an on-path observer can face, plain UDP port 53 or DNS over HTTPS."""


@dataclass(frozen=True)
class ObserverView:
    """What an on-path observer learns about a browsing session.

    Attributes
    ----------
    transport : str
        One of :data:`DOH_TRANSPORTS`.
    ech : bool
        Whether TLS Encrypted Client Hello hides the server name.
    visited : tuple of str
        The distinct names the user visited, in order of first visit.
    hosting : tuple of tuple of str and str
        ``(name, address)`` for every visited name, sorted by name.
    from_dns : tuple of str
        Names read from DNS queries in the clear.
    from_sni : tuple of str
        Names read from the TLS Server Name Indication.
    from_address : tuple of str
        Names given away by a destination address that hosts no other visited name.
    identified : tuple of str
        Every name the observer learns, in visit order.
    fraction : float
        ``len(identified) / len(visited)``.
    """

    transport: str
    ech: bool
    visited: tuple[str, ...]
    hosting: tuple[tuple[str, str], ...]
    from_dns: tuple[str, ...]
    from_sni: tuple[str, ...]
    from_address: tuple[str, ...]
    identified: tuple[str, ...]
    fraction: float
