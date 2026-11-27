"""Snort-like signature rules over a packet trace.

Roesch's Snort (1999) made a network intrusion detector something one
person could run: a rule names a protocol, two endpoints and a direction in
its header, and options in parentheses add a message and the bytes that
must occur in the payload. This module parses a small subset of that
language and runs it packet by packet over a
:class:`~cybersecuritykit.network.core.base.Traffic` trace, searching
payloads with :func:`~cybersecuritykit.detection.systems.matching.boyer_moore`
as Snort 1.x did. There is no stream reassembly, so a signature split
across segments is missed; see
:mod:`cybersecuritykit.detection.systems.reassembly`.
"""

import ipaddress
from collections.abc import Iterable

from cybersecuritykit.detection.core.base import Alert, SnortResult, SnortRule
from cybersecuritykit.detection.systems.matching import boyer_moore
from cybersecuritykit.detection.utils.inputs import check_traffic
from cybersecuritykit.network.core.base import TCP_FLAGS, Packet, Traffic
from cybersecuritykit.network.utils.addresses import check_address, check_port, check_prefix

__all__ = ["RULE_PROTOCOLS", "parse_rule", "rule_matches", "snort"]

RULE_PROTOCOLS = ("tcp", "udp", "icmp", "ip")
"""Protocols a rule header may name; ``ip`` matches every packet."""


def _check_endpoint(value: str, name: str) -> None:
    if value == "any":
        return
    if "/" in value:
        check_prefix(value, name)
    else:
        check_address(value, name)


def _check_ports(value: str, name: str) -> None:
    if value == "any":
        return
    low, colon, high = value.partition(":")
    ends = [low, high] if colon else [low]
    if not any(ends) or not all(end.isdigit() for end in ends if end):
        raise ValueError(f"{name} must be any, a port or a range lo:hi")
    for end in ends:
        if end:
            check_port(int(end), name)


def _split_options(body: str) -> list[tuple[str, str]]:
    options: list[tuple[str, str]] = []
    i = 0
    while i < len(body):
        while i < len(body) and body[i] in " \t;":
            i += 1
        if i == len(body):
            break
        start, quoted = i, False
        while i < len(body) and (quoted or body[i] != ";"):
            if body[i] == '"':
                quoted = not quoted
            i += 1
        if quoted:
            raise ValueError("unterminated quoted string in rule options")
        key, _, value = body[start:i].partition(":")
        options.append((key.strip(), value.strip()))
    return options


def _unquote(value: str, key: str) -> str:
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        raise ValueError(f"{key} needs a quoted value")
    return value[1:-1]


def _content(text: str) -> bytes:
    parts = text.split("|")
    if len(parts) % 2 == 0:
        raise ValueError("content has an unclosed |hex| block")
    out = bytearray()
    for i, part in enumerate(parts):
        if i % 2:
            try:
                out += bytes.fromhex(part)
            except ValueError:
                raise ValueError(f"bad hex bytes in content: {part!r}") from None
        else:
            out += part.encode("ascii")
    if not out:
        raise ValueError("content must not be empty")
    return bytes(out)


def parse_rule(text: str) -> SnortRule:
    """Parse one rule of the form ``alert <proto> <src> <port> -> <dst> <port> (<options>)``.

    Supported options are ``msg``, ``content`` (with ``|de ad|`` hex blocks,
    repeatable), ``nocase`` (applies to the content before it), ``flags``
    (TCP flags that must be exactly the packet's) and ``sid``.

    Parameters
    ----------
    text : str
        The rule. Addresses must be ``any``, or lie in an RFC 5737 block.

    Returns
    -------
    SnortRule

    Raises
    ------
    ValueError
        The rule is outside the supported subset.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> rule = detection.parse_rule(
    ...     'alert tcp any any -> 203.0.113.0/24 80 (msg:"toy probe"; content:"|de ad|"; sid:1;)'
    ... )
    >>> rule.dst, rule.dport, rule.contents, rule.sid
    ('203.0.113.0/24', '80', (b'\\xde\\xad',), 1)
    """
    if not isinstance(text, str):
        raise TypeError("rule must be a string")
    head, paren, rest = text.strip().partition("(")
    if not paren or not rest.endswith(")"):
        raise ValueError("rule options must be enclosed in parentheses")
    fields = head.split()
    if len(fields) != 7:
        raise ValueError("rule header must be: action proto src sport -> dst dport")
    action, protocol, src, sport, direction, dst, dport = fields
    if action != "alert":
        raise ValueError("only the alert action is supported")
    if protocol not in RULE_PROTOCOLS:
        raise ValueError(f"protocol must be one of {RULE_PROTOCOLS}")
    if direction != "->":
        raise ValueError("only the -> direction is supported")
    _check_endpoint(src, "src")
    _check_endpoint(dst, "dst")
    _check_ports(sport, "sport")
    _check_ports(dport, "dport")
    msg, flags, sid = "", "", 0
    contents: list[bytes] = []
    nocase: list[bool] = []
    for key, value in _split_options(rest[:-1]):
        if key == "msg":
            msg = _unquote(value, key)
        elif key == "content":
            contents.append(_content(_unquote(value, key)))
            nocase.append(False)
        elif key == "nocase":
            if not contents:
                raise ValueError("nocase must follow a content option")
            nocase[-1] = True
        elif key == "flags":
            if not value or any(f not in TCP_FLAGS for f in value):
                raise ValueError(f"flags must be letters from {TCP_FLAGS!r}")
            flags = value
        elif key == "sid":
            if not value.isdigit():
                raise ValueError("sid must be a non-negative integer")
            sid = int(value)
        else:
            raise ValueError(f"unsupported rule option: {key!r}")
    if not msg:
        raise ValueError("rule needs a msg option")
    return SnortRule(
        action, protocol, src, sport, dst, dport, msg, tuple(contents), tuple(nocase), flags, sid
    )


def _address_matches(spec: str, address: str) -> bool:
    if spec == "any":
        return True
    if "/" in spec:
        return ipaddress.IPv4Address(address) in ipaddress.IPv4Network(spec)
    return spec == address


def _port_matches(spec: str, port: int) -> bool:
    if spec == "any":
        return True
    low, colon, high = spec.partition(":")
    if not colon:
        return port == int(low)
    return int(low or 0) <= port <= int(high or 65535)


def _header_matches(rule: SnortRule, packet: Packet) -> bool:
    return (
        rule.protocol in ("ip", packet.protocol)
        and _address_matches(rule.src, packet.src)
        and _address_matches(rule.dst, packet.dst)
        and _port_matches(rule.sport, packet.sport)
        and _port_matches(rule.dport, packet.dport)
        and (not rule.flags or (packet.protocol == "tcp" and set(rule.flags) == set(packet.flags)))
    )


def _content_steps(rule: SnortRule, payload: bytes) -> tuple[bool, int]:
    steps = 0
    for content, fold in zip(rule.contents, rule.nocase, strict=True):
        haystack = payload.lower() if fold else payload
        result = boyer_moore(content.lower() if fold else content, haystack)
        steps += result.steps
        if not result.matches:
            return False, steps
    return True, steps


def rule_matches(rule: SnortRule, packet: Packet) -> bool:
    """Whether ``packet`` fires ``rule``: header test, then every content.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> rule = detection.parse_rule('alert tcp any any -> any 80 (msg:"syn"; flags:S;)')
    >>> detection.rule_matches(rule, network.Packet(0.0, "192.0.2.1", "203.0.113.1", "tcp",
    ...                                             40000, 80, "S"))
    True
    """
    if not isinstance(rule, SnortRule):
        raise TypeError("rule must be a SnortRule")
    if not isinstance(packet, Packet):
        raise TypeError("packet must be a Packet")
    return _header_matches(rule, packet) and _content_steps(rule, packet.payload)[0]


def snort(traffic: Traffic, rules: Iterable[SnortRule | str]) -> SnortResult:
    """Run rules over every packet of a trace and collect the alerts.

    Parameters
    ----------
    traffic : Traffic
        For instance from :func:`~cybersecuritykit.network.systems.traffic.benign_traffic`.
    rules : iterable of SnortRule or str
        Rules, parsed with :func:`parse_rule` if given as text.

    Returns
    -------
    SnortResult
        One alert per packet and matching rule, with the packet's label.

    References
    ----------
    M. Roesch, "Snort: lightweight intrusion detection for networks",
    *Proceedings of LISA '99*, 229-238, 1999.

    Examples
    --------
    >>> from cybersecuritykit import detection, network
    >>> trace = network.benign_traffic(20.0, 2.0, seed=1)
    >>> rule = 'alert tcp any any -> any 80 (msg:"news"; content:"GET /news";)'
    >>> result = detection.snort(trace, [rule])
    >>> {alert.kind for alert in result.alerts}
    {'news'}
    """
    check_traffic(traffic)
    parsed = tuple(rule if isinstance(rule, SnortRule) else parse_rule(rule) for rule in rules)
    if not parsed:
        raise ValueError("rules must not be empty")
    alerts: list[Alert] = []
    header_matches = steps = 0
    for packet in traffic.packets:
        for rule in parsed:
            if not _header_matches(rule, packet):
                continue
            if rule.contents:
                header_matches += 1
            hit, cost = _content_steps(rule, packet.payload)
            steps += cost
            if hit:
                alerts.append(
                    Alert(
                        packet.time,
                        packet.src,
                        packet.dst,
                        packet.dport,
                        rule.msg,
                        "snort",
                        packet.label,
                    )
                )
    return SnortResult(tuple(alerts), len(traffic.packets), header_matches, steps)
