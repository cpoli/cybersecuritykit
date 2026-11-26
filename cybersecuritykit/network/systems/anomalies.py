"""Firewall rule-set anomalies (Al-Shaer and Hamed, 2004).

In a first-match rule list, the meaning of a rule depends on every rule above
it. Al-Shaer and Hamed compared each pair of rules field by field (protocol,
addresses, ports) and named the four ways a pair can go wrong:

* **shadowing**: the later rule matches only packets the earlier one already
  matched, with the opposite action, so it can never fire;
* **redundancy**: the same, with the same action, so it is dead weight; or
  the earlier rule is a special case of a later one with the same action
  and no rule in between with the opposite action overlaps it;
* **generalization**: the later rule strictly contains the earlier one and
  has the opposite action, so the earlier rule is an exception (often
  intended, worth a warning);
* **correlation**: the rules overlap without either containing the other,
  with opposite actions, so their order silently decides the overlap.

References
----------
E. S. Al-Shaer and H. H. Hamed, "Modeling and management of firewall
policies", IEEE Transactions on Network and Service Management 1(1):2-10,
2004.
"""

import ipaddress
from collections.abc import Sequence

from cybersecuritykit.network.core.base import FirewallRule, RuleAnomaly

__all__ = ["rule_anomalies"]

_UNIVERSE = ipaddress.IPv4Network("0.0.0.0/0")


def _relation(a_in_b: bool, b_in_a: bool, disjoint: bool) -> str:
    if disjoint:
        return "disjoint"
    if a_in_b and b_in_a:
        return "equal"
    if a_in_b:
        return "subset"
    if b_in_a:
        return "superset"
    return "overlap"


def _network(prefix: str) -> ipaddress.IPv4Network:
    return _UNIVERSE if prefix == "any" else ipaddress.IPv4Network(prefix)


def _fields(a: FirewallRule, b: FirewallRule) -> list[str]:
    relations = [
        _relation(
            b.protocol in ("any", a.protocol),
            a.protocol in ("any", b.protocol),
            "any" not in (a.protocol, b.protocol) and a.protocol != b.protocol,
        )
    ]
    for x, y in ((_network(a.src), _network(b.src)), (_network(a.dst), _network(b.dst))):
        relations.append(_relation(x.subnet_of(y), y.subnet_of(x), not x.overlaps(y)))
    for (lo1, hi1), (lo2, hi2) in ((a.sport, b.sport), (a.dport, b.dport)):
        relations.append(
            _relation(lo2 <= lo1 and hi1 <= hi2, lo1 <= lo2 and hi2 <= hi1, hi1 < lo2 or hi2 < lo1)
        )
    relations.append(
        _relation(a.established or not b.established, b.established or not a.established, False)
    )
    return relations


def rule_anomalies(rules: Sequence[FirewallRule]) -> tuple[RuleAnomaly, ...]:
    """Classify every ordered pair of rules.

    Parameters
    ----------
    rules : sequence of FirewallRule
        A first-match rule list.

    Returns
    -------
    tuple of RuleAnomaly
        One entry per anomalous pair ``(i, j)`` with ``i < j``, in order.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> rules = [network.FirewallRule("deny", "tcp"),
    ...          network.FirewallRule("allow", "tcp", dport=(80, 80))]
    >>> network.rule_anomalies(rules)[0].kind
    'shadowing'
    """
    if not all(isinstance(rule, FirewallRule) for rule in rules):
        raise TypeError("rules must be FirewallRule instances")
    found: list[RuleAnomaly] = []
    for j, later in enumerate(rules):
        for i, earlier in enumerate(rules[:j]):
            relations = set(_fields(later, earlier))
            same = later.action == earlier.action
            if "disjoint" in relations:
                continue
            if relations <= {"equal", "subset"}:
                kind = "redundancy" if same else "shadowing"
            elif relations <= {"equal", "superset"}:
                if not same:
                    kind = "generalization"
                elif any(
                    rule.action != earlier.action and "disjoint" not in _fields(rule, earlier)
                    for rule in rules[i + 1 : j]
                ):
                    continue
                else:
                    kind = "redundancy"
            elif same:
                continue
            else:
                kind = "correlation"
            found.append(RuleAnomaly(kind, i, j))
    return tuple(found)
