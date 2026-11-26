"""Network security on simulated networks: firewalls, scans, floods, and spoofing."""

from cybersecuritykit.network.core.base import (
    ANOMALY_KINDS,
    ARP_OPS,
    ARP_POLICIES,
    DNS_POISON_METHODS,
    FIREWALL_ACTIONS,
    ICMP_TYPES,
    PROTOCOLS,
    RIP_INFINITY,
    ROUTE_SOURCES,
    SCAN_KINDS,
    STACK_STYLES,
    TCP_FLAGS,
    ArpCache,
    ArpPacket,
    ArpPoisonResult,
    AsGraph,
    BackscatterResult,
    DnsPoisonResult,
    FilterResult,
    FirewallRule,
    HijackResult,
    HostStack,
    MarkingResult,
    Packet,
    RipUpdate,
    Route,
    RoutingTable,
    RuleAnomaly,
    ScanResult,
    SequencePredictionResult,
    SmurfResult,
    SynFloodResult,
    Traffic,
)
from cybersecuritykit.network.systems.anomalies import rule_anomalies
from cybersecuritykit.network.systems.arp import (
    ATTACKER_HOST,
    GATEWAY,
    VICTIM,
    arp_poison,
    arp_receive,
)
from cybersecuritykit.network.systems.backscatter import backscatter
from cybersecuritykit.network.systems.bgp import (
    bgp_hijack,
    random_as_graph,
)
from cybersecuritykit.network.systems.dns import (
    EPHEMERAL_PORTS,
    dns_cache_poisoning,
)
from cybersecuritykit.network.systems.firewall import filter_packets
from cybersecuritykit.network.systems.marking import (
    marking_bound,
    packet_marking,
)
from cybersecuritykit.network.systems.routing import rip_update
from cybersecuritykit.network.systems.scanning import (
    SCANNER,
    port_scan,
)
from cybersecuritykit.network.systems.smurf import (
    AMPLIFIER_BROADCAST,
    smurf_attack,
)
from cybersecuritykit.network.systems.synflood import (
    SYN_COOKIE_MSS,
    SYN_COOKIE_PERIOD,
    check_syn_cookie,
    syn_cookie,
    syn_flood,
)
from cybersecuritykit.network.systems.tcp import (
    ISN_SCHEMES,
    initial_sequence_number,
    sequence_prediction,
)
from cybersecuritykit.network.systems.traffic import (
    benign_traffic,
    merge_traffic,
    scan_traffic,
    syn_flood_traffic,
)
from cybersecuritykit.network.utils.addresses import (
    DOCUMENTATION_ASNS,
    documentation_mac,
    host_address,
    host_name,
)
from cybersecuritykit.network.utils.dns_wire import (
    dns_query,
    dns_response,
)

__all__: list[str] = [
    "ANOMALY_KINDS",
    "ARP_OPS",
    "ARP_POLICIES",
    "DNS_POISON_METHODS",
    "FIREWALL_ACTIONS",
    "ICMP_TYPES",
    "PROTOCOLS",
    "RIP_INFINITY",
    "ROUTE_SOURCES",
    "SCAN_KINDS",
    "STACK_STYLES",
    "TCP_FLAGS",
    "ArpCache",
    "ArpPacket",
    "ArpPoisonResult",
    "AsGraph",
    "BackscatterResult",
    "DnsPoisonResult",
    "FilterResult",
    "FirewallRule",
    "HijackResult",
    "HostStack",
    "MarkingResult",
    "Packet",
    "RipUpdate",
    "Route",
    "RoutingTable",
    "RuleAnomaly",
    "ScanResult",
    "SequencePredictionResult",
    "SmurfResult",
    "SynFloodResult",
    "Traffic",
    "rule_anomalies",
    "VICTIM",
    "GATEWAY",
    "ATTACKER_HOST",
    "arp_poison",
    "arp_receive",
    "backscatter",
    "bgp_hijack",
    "random_as_graph",
    "EPHEMERAL_PORTS",
    "dns_cache_poisoning",
    "filter_packets",
    "marking_bound",
    "packet_marking",
    "rip_update",
    "SCANNER",
    "port_scan",
    "AMPLIFIER_BROADCAST",
    "smurf_attack",
    "SYN_COOKIE_MSS",
    "SYN_COOKIE_PERIOD",
    "check_syn_cookie",
    "syn_cookie",
    "syn_flood",
    "ISN_SCHEMES",
    "initial_sequence_number",
    "sequence_prediction",
    "benign_traffic",
    "merge_traffic",
    "scan_traffic",
    "syn_flood_traffic",
    "DOCUMENTATION_ASNS",
    "documentation_mac",
    "host_address",
    "host_name",
    "dns_query",
    "dns_response",
]
