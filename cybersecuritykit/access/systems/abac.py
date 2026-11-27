"""Attribute-based access control and XACML (OASIS 2003; NIST 2014).

OASIS, *eXtensible Access Control Markup Language (XACML) Version 1.0*,
OASIS Standard (18 February 2003); V. C. Hu et al., *Guide to Attribute Based
Access Control (ABAC) Definition and Considerations*, NIST SP 800-162 (2014),
doi:10.6028/NIST.SP.800-162. Decisions are computed from attributes of the
subject, the resource, the action and the environment rather than from
identities or roles: "doctors may read records of their own ward during
working hours". A policy decision point evaluates rules, each with a target
of attribute tests and an effect, and a *combining algorithm* resolves
conflicts: deny-overrides, permit-overrides or first-applicable. This
teaching version flattens XACML's policy sets, obligations and
Indeterminate results: a missing or mistyped attribute simply fails to match.
"""

from collections.abc import Iterable, Mapping

from cybersecuritykit.access.core.base import ABACCondition, ABACDecision, ABACPolicy, ABACRule
from cybersecuritykit.access.utils.checks import label

__all__ = ["abac_condition", "abac_decide", "abac_policy", "abac_rule"]

_OPERATORS = ("==", "!=", "in", ">=", "<=")
_EFFECTS = ("Permit", "Deny")
_COMBINING = ("deny-overrides", "permit-overrides", "first-applicable")

Value = str | int


def _scalar(value: object, name: str) -> Value:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise TypeError(f"{name} must be a str or int, not {type(value).__name__}")
    return value


def abac_condition(attribute: str, operator: str, value: Value | Iterable[Value]) -> ABACCondition:
    """One attribute test, such as ``abac_condition("environment.hour", ">=", 8)``.

    Raises
    ------
    ValueError
        Unknown operator.
    TypeError
        ``"in"`` without a collection, an order test without an int, or a
        value that is neither str nor int.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> c = access.abac_condition("subject.role", "in", ["doctor", "nurse"])
    >>> sorted(c.value)
    ['doctor', 'nurse']
    """
    label(attribute, "attribute")
    if operator not in _OPERATORS:
        raise ValueError(f"operator must be one of {_OPERATORS}")
    if operator == "in":
        if isinstance(value, (str, int)):
            raise TypeError("'in' needs a collection of values")
        return ABACCondition(attribute, operator, frozenset(_scalar(v, "value") for v in value))
    scalar = _scalar(value, "value")
    if operator in (">=", "<=") and not isinstance(scalar, int):
        raise TypeError(f"{operator!r} needs an int value")
    return ABACCondition(attribute, operator, scalar)


def abac_rule(effect: str, conditions: Iterable[ABACCondition]) -> ABACRule:
    """A rule with ``effect`` ``"Permit"`` or ``"Deny"`` when all conditions match.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.abac_rule("Permit", []).effect
    'Permit'
    """
    if effect not in _EFFECTS:
        raise ValueError(f"effect must be one of {_EFFECTS}")
    tests = tuple(conditions)
    for c in tests:
        if not isinstance(c, ABACCondition):
            raise TypeError(f"conditions must be ABACCondition, not {type(c).__name__}")
    return ABACRule(effect, tests)


def abac_policy(rules: Iterable[ABACRule], combining: str) -> ABACPolicy:
    """Rules combined by ``"deny-overrides"``, ``"permit-overrides"`` or ``"first-applicable"``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.abac_policy([], "deny-overrides").combining
    'deny-overrides'
    """
    if combining not in _COMBINING:
        raise ValueError(f"combining must be one of {_COMBINING}")
    chosen = tuple(rules)
    for r in chosen:
        if not isinstance(r, ABACRule):
            raise TypeError(f"rules must be ABACRule, not {type(r).__name__}")
    return ABACPolicy(chosen, combining)


def _matches(condition: ABACCondition, attributes: Mapping[str, Value]) -> bool:
    if condition.attribute not in attributes:
        return False
    actual, wanted = attributes[condition.attribute], condition.value
    if isinstance(wanted, frozenset):
        return actual in wanted
    if type(actual) is not type(wanted):
        return False
    if condition.operator == "==":
        return actual == wanted
    if condition.operator == "!=":
        return actual != wanted
    assert isinstance(actual, int) and isinstance(wanted, int)
    return actual >= wanted if condition.operator == ">=" else actual <= wanted


def abac_decide(policy: ABACPolicy, attributes: Mapping[str, Value]) -> ABACDecision:
    """Evaluate ``policy`` against a request's attributes.

    Under deny-overrides a matching Deny ends evaluation, and under
    permit-overrides a matching Permit does; first-applicable stops at the
    first rule that matches.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> rule = access.abac_rule("Permit", [access.abac_condition("subject.role", "==", "doctor")])
    >>> policy = access.abac_policy([rule], "first-applicable")
    >>> access.abac_decide(policy, {"subject.role": "doctor"})
    ABACDecision(decision='Permit', rule=0, evaluated=1)
    """
    decisive = {"deny-overrides": "Deny", "permit-overrides": "Permit"}.get(policy.combining)
    fallback: tuple[str, int] | None = None
    for i, rule in enumerate(policy.rules):
        if not all(_matches(c, attributes) for c in rule.conditions):
            continue
        if decisive is None or rule.effect == decisive:
            return ABACDecision(rule.effect, i, i + 1)
        if fallback is None:
            fallback = (rule.effect, i)
    evaluated = len(policy.rules)
    if fallback is None:
        return ABACDecision("NotApplicable", None, evaluated)
    return ABACDecision(fallback[0], fallback[1], evaluated)
