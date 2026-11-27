"""Tests for cybersecuritykit.detection.systems.snort."""

import pytest

import cybersecuritykit as csk

detection = csk.detection
network = csk.network


def _packet(**overrides):
    fields = dict(
        time=0.0,
        src="192.0.2.10",
        dst="203.0.113.10",
        protocol="tcp",
        sport=40000,
        dport=80,
        flags="PA",
        payload=b"GET /admin HTTP/1.1",
    )
    fields.update(overrides)
    return network.Packet(**fields)


def test_parse_rule_reads_header_and_options():
    rule = detection.parse_rule(
        "alert tcp 192.0.2.0/24 1024: -> 203.0.113.10 :1023 "
        '(msg:"probe; really"; content:"GET |2f|ad"; nocase; content:"x"; flags:PA; sid:7;)'
    )
    assert (rule.action, rule.protocol) == ("alert", "tcp")
    assert (rule.src, rule.sport) == ("192.0.2.0/24", "1024:")
    assert (rule.dst, rule.dport, rule.msg) == ("203.0.113.10", ":1023", "probe; really")
    assert rule.contents == (b"GET /ad", b"x")
    assert rule.nocase == (True, False)
    assert (rule.flags, rule.sid) == ("PA", 7)


@pytest.mark.parametrize(
    "text",
    [
        'alert tcp any any -> any 80 msg:"x"',
        'alert tcp any any -> any (msg:"x";)',
        'log tcp any any -> any 80 (msg:"x";)',
        'alert gre any any -> any 80 (msg:"x";)',
        'alert tcp any any <> any 80 (msg:"x";)',
        'alert tcp any any -> any http (msg:"x";)',
        'alert tcp any any -> any : (msg:"x";)',
        'alert tcp any any -> any 70000 (msg:"x";)',
        'alert tcp 10.0.0.1 any -> any 80 (msg:"x";)',
        'alert tcp any any -> 10.0.0.0/8 80 (msg:"x";)',
        'alert tcp any any -> any 80 (msg:"x)',
        "alert tcp any any -> any 80 (msg:x;)",
        'alert tcp any any -> any 80 (msg:"";)',
        'alert tcp any any -> any 80 (content:"a";)',
        'alert tcp any any -> any 80 (msg:"x"; content:"|de ad";)',
        'alert tcp any any -> any 80 (msg:"x"; content:"|zz|";)',
        'alert tcp any any -> any 80 (msg:"x"; content:"";)',
        'alert tcp any any -> any 80 (msg:"x"; nocase;)',
        'alert tcp any any -> any 80 (msg:"x"; flags:Q;)',
        'alert tcp any any -> any 80 (msg:"x"; flags:;)',
        'alert tcp any any -> any 80 (msg:"x"; sid:-1;)',
        'alert tcp any any -> any 80 (msg:"x"; pcre:"/a/";)',
    ],
)
def test_parse_rule_rejects_rules_outside_the_subset(text):
    with pytest.raises(ValueError):
        detection.parse_rule(text)


def test_parse_rule_requires_text():
    with pytest.raises(TypeError):
        detection.parse_rule(b"alert")


def test_rule_matches_checks_header_flags_and_contents():
    packet = _packet()
    anything = detection.parse_rule('alert ip any any -> any any (msg:"a")')
    assert detection.rule_matches(anything, packet)
    hit = 'alert tcp 192.0.2.0/24 any -> 203.0.113.10 80 (msg:"a"; content:"/ADMIN"; nocase;)'
    assert detection.rule_matches(detection.parse_rule(hit), packet)
    cased = 'alert tcp any any -> any 80 (msg:"a"; content:"/ADMIN";)'
    assert not detection.rule_matches(detection.parse_rule(cased), packet)
    ranged = 'alert tcp any 1024: -> any :100 (msg:"a"; flags:AP;)'
    assert detection.rule_matches(detection.parse_rule(ranged), packet)
    assert not detection.rule_matches(detection.parse_rule(ranged), _packet(sport=80))
    assert not detection.rule_matches(detection.parse_rule(ranged), _packet(flags="S"))
    udp = _packet(protocol="udp", flags="", dport=53)
    assert not detection.rule_matches(detection.parse_rule(ranged), udp)
    host = 'alert tcp any any -> 203.0.113.11 any (msg:"a";)'
    assert not detection.rule_matches(detection.parse_rule(host), packet)
    port = 'alert tcp any any -> any 81 (msg:"a";)'
    assert not detection.rule_matches(detection.parse_rule(port), packet)
    with pytest.raises(TypeError):
        detection.rule_matches("rule", packet)
    with pytest.raises(TypeError):
        detection.rule_matches(detection.parse_rule(port), "packet")


def test_snort_alerts_with_ground_truth_and_counts_work():
    trace = network.merge_traffic(
        network.benign_traffic(20.0, 2.0, seed=1),
        network.scan_traffic("198.51.100.7", ["203.0.113.10"], range(20, 30), seed=2),
    )
    rules = [
        'alert tcp any any -> any 80 (msg:"news"; content:"GET /news";)',
        detection.parse_rule('alert tcp 198.51.100.7 any -> any any (msg:"syn"; flags:S;)'),
    ]
    result = detection.snort(trace, rules)
    assert result.packets == len(trace.packets)
    news = [a for a in result.alerts if a.kind == "news"]
    syns = [a for a in result.alerts if a.kind == "syn"]
    assert news and all(a.sensor == "snort" and not a.is_attack for a in news)
    assert len(syns) == 10 and all(a.is_attack for a in syns)
    assert result.header_matches >= len(news)
    assert result.steps > 0
    with pytest.raises(ValueError, match="empty"):
        detection.snort(trace, [])
    with pytest.raises(TypeError):
        detection.snort([], rules)
