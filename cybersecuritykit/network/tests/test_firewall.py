"""Packet filters and rule-set anomalies, through the public API of cybersecuritykit.network."""

import pytest

import cybersecuritykit as csk

network = csk.network
Rule, Packet = network.FirewallRule, network.Packet
INSIDE, CLIENT, WEB, ATTACKER = "192.0.2.0/24", "192.0.2.10", "203.0.113.10", "198.51.100.66"

# A Cheswick-Bellovin style policy: inside hosts may open TCP connections out,
# replies come back in on "established" (ACK set) packets, everything else dies.
POLICY = (
    Rule("allow", "tcp", src=INSIDE, name="outbound"),
    Rule("allow", "tcp", dst=INSIDE, established=True, name="replies"),
)


def handshake():
    return [
        Packet(0.0, CLIENT, WEB, "tcp", 40000, 80, "S"),
        Packet(0.1, WEB, CLIENT, "tcp", 80, 40000, "SA"),
        Packet(0.2, CLIENT, WEB, "tcp", 40000, 80, "A"),
    ]


def forged_ack():
    return Packet(1.0, ATTACKER, CLIENT, "tcp", 4444, 22, "A", label="forged_ack")


def test_first_match_wins_and_the_default_denies():
    rules = (Rule("deny", "tcp", dport=(22, 22)), Rule("allow", "tcp"))
    ssh = Packet(0.0, ATTACKER, CLIENT, "tcp", 4444, 22, "S")
    web = Packet(0.0, ATTACKER, CLIENT, "tcp", 4444, 80, "S")
    ping = Packet(0.0, ATTACKER, CLIENT, "icmp", flags="echo")
    result = network.filter_packets(rules, [ssh, web, ping])
    assert result.decisions == ("deny", "allow", "deny")
    assert result.matched == (0, 1, None)
    assert (result.allowed, result.denied) == (1, 2)
    opened = network.filter_packets(rules, [ping], default="allow")
    assert opened.decisions == ("allow",)


def test_stateless_established_rule_admits_replies_and_forged_acks():
    result = network.filter_packets(POLICY, [*handshake(), forged_ack()])
    assert result.decisions == ("allow",) * 4


def test_stateful_filter_admits_only_tracked_connections():
    result = network.filter_packets(POLICY, [*handshake(), forged_ack()], stateful=True)
    assert result.decisions == ("allow", "allow", "allow", "deny")
    # The reply was admitted by the connection table, not by a rule.
    assert result.matched == (0, None, None, None)


def test_a_stateful_filter_does_not_track_denied_syns():
    rules = (Rule("allow", "tcp", dst=INSIDE, established=True),)
    syn = Packet(0.0, CLIENT, WEB, "tcp", 40000, 80, "S")
    reply = Packet(0.1, WEB, CLIENT, "tcp", 80, 40000, "SA")
    assert network.filter_packets(rules, [syn, reply], stateful=True).decisions == ("deny",) * 2


def test_rule_fields_match_protocol_addresses_and_ports():
    rule = Rule("allow", "udp", src="198.51.100.0/24", dst=WEB + "/32", sport=(1024, 65535))
    hit = Packet(0.0, ATTACKER, WEB, "udp", 5353, 53)
    assert rule.matches(hit)
    assert not rule.matches(Packet(0.0, ATTACKER, WEB, "udp", 53, 53))
    assert not rule.matches(Packet(0.0, CLIENT, WEB, "udp", 5353, 53))
    assert not rule.matches(Packet(0.0, ATTACKER, "203.0.113.11", "udp", 5353, 53))
    assert not rule.matches(Packet(0.0, ATTACKER, WEB, "tcp", 5353, 53, "S"))
    assert not Rule("allow", "any", established=True).matches(hit)


@pytest.mark.parametrize(
    ("kwargs", "error", "match"),
    [
        ({"action": "reject"}, ValueError, "action"),
        ({"protocol": "sctp"}, ValueError, "protocol"),
        ({"src": "10.0.0.0/8"}, ValueError, "src"),
        ({"dport": (90, 80)}, ValueError, "dport"),
        ({"dport": (0, 70000)}, ValueError, "dport"),
        ({"sport": 80}, TypeError, "sport"),
        ({"established": 1}, TypeError, "established"),
        ({"protocol": "udp", "established": True}, ValueError, "established"),
    ],
)
def test_rule_validation(kwargs, error, match):
    args = {"action": "allow", "protocol": "tcp", **kwargs}
    with pytest.raises(error, match=match):
        Rule(**args)


def test_filter_validation():
    with pytest.raises(ValueError, match="default"):
        network.filter_packets(POLICY, [], default="drop")
    with pytest.raises(TypeError, match="rules"):
        network.filter_packets([None], [])  # type: ignore[list-item]
    with pytest.raises(TypeError, match="packets"):
        network.filter_packets(POLICY, [None])  # type: ignore[list-item]


# Al-Shaer and Hamed (2004) classify every ordered pair of rules.


def kinds(rules):
    return [(a.kind, a.first, a.second) for a in network.rule_anomalies(rules)]


def test_shadowing_a_later_rule_that_can_never_fire():
    rules = (Rule("deny", "tcp", src="198.51.100.0/24"), Rule("allow", "tcp", src=ATTACKER + "/32"))
    assert kinds(rules) == [("shadowing", 0, 1)]


def test_redundancy_a_later_rule_with_the_same_action():
    rules = (Rule("deny", "any"), Rule("deny", "udp", dport=(53, 53)))
    assert kinds(rules) == [("redundancy", 0, 1)]


def test_generalization_a_later_rule_that_covers_an_exception():
    rules = (Rule("deny", "tcp", dport=(23, 23)), Rule("allow", "tcp"))
    assert kinds(rules) == [("generalization", 0, 1)]


def test_correlation_overlapping_rules_with_different_actions():
    rules = (
        Rule("allow", "tcp", src=INSIDE),
        Rule("deny", "tcp", dst=WEB + "/32"),
    )
    assert kinds(rules) == [("correlation", 0, 1)]
    ranges = (Rule("allow", "tcp", dport=(0, 100)), Rule("deny", "tcp", dport=(50, 200)))
    assert kinds(ranges) == [("correlation", 0, 1)]


def test_disjoint_and_same_action_overlaps_are_not_anomalies():
    disjoint = (Rule("deny", "tcp"), Rule("allow", "udp"))
    overlap = (Rule("allow", "tcp", src=INSIDE), Rule("allow", "tcp", dst=WEB + "/32"))
    ports = (Rule("allow", "tcp", dport=(0, 10)), Rule("deny", "tcp", dport=(20, 30)))
    addresses = (Rule("allow", "tcp", src=INSIDE), Rule("deny", "tcp", src="203.0.113.0/24"))
    for rules in (disjoint, overlap, ports, addresses):
        assert kinds(rules) == []


def test_established_flag_is_a_narrower_match():
    rules = (Rule("allow", "tcp", established=True), Rule("deny", "tcp"))
    assert kinds(rules) == [("generalization", 0, 1)]
    flipped = (Rule("deny", "tcp"), Rule("allow", "tcp", established=True))
    assert kinds(flipped) == [("shadowing", 0, 1)]
    assert kinds(POLICY) == []


def test_rule_anomalies_validation():
    with pytest.raises(TypeError, match="rules"):
        network.rule_anomalies([1])  # type: ignore[list-item]


def test_an_earlier_special_case_with_the_same_action_is_redundant():
    narrow, broad = Rule("allow", "tcp", dport=(80, 80)), Rule("allow", "tcp")
    assert kinds((narrow, broad)) == [("redundancy", 0, 1)]
    # Not redundant when a rule in between would catch part of it otherwise.
    between = Rule("deny", "tcp", src=ATTACKER + "/32")
    assert kinds((narrow, between, broad)) == [
        ("correlation", 0, 1),
        ("generalization", 1, 2),
    ]
