"""Network security on simulated networks: firewalls, scans, floods, and spoofing."""

from cybersecuritykit.network.core.base import (
    ANOMALY_KINDS,
    ARP_OPS,
    ARP_POLICIES,
    ArpCache,
    ArpPacket,
    ArpPoisonResult,
    FilterResult,
    FIREWALL_ACTIONS,
    FirewallRule,
    ICMP_TYPES,
    Packet,
    PROTOCOLS,
    RIP_INFINITY,
    RipUpdate,
    Route,
    ROUTE_SOURCES,
    RoutingTable,
    RuleAnomaly,
    SequencePredictionResult,
    TCP_FLAGS,
    Traffic,
)
from cybersecuritykit.network.systems.anomalies import rule_anomalies
from cybersecuritykit.network.systems.arp import (
    arp_poison,
    arp_receive,
    ATTACKER_HOST,
    GATEWAY,
    VICTIM,
)
from cybersecuritykit.network.systems.firewall import filter_packets
from cybersecuritykit.network.systems.routing import rip_update
from cybersecuritykit.network.systems.tcp import (
    initial_sequence_number,
    ISN_SCHEMES,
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
    "FIREWALL_ACTIONS",
    "ICMP_TYPES",
    "PROTOCOLS",
    "RIP_INFINITY",
    "ROUTE_SOURCES",
    "TCP_FLAGS",
    "ArpCache",
    "ArpPacket",
    "ArpPoisonResult",
    "FilterResult",
    "FirewallRule",
    "Packet",
    "RipUpdate",
    "Route",
    "RoutingTable",
    "RuleAnomaly",
    "SequencePredictionResult",
    "Traffic",
    "rule_anomalies",
    "VICTIM",
    "GATEWAY",
    "ATTACKER_HOST",
    "arp_poison",
    "arp_receive",
    "filter_packets",
    "rip_update",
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
