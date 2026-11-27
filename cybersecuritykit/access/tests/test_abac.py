"""XACML-style attribute-based access control, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

DOCTOR_IN_HOURS = access.abac_rule(
    "Permit",
    [
        access.abac_condition("subject.role", "==", "doctor"),
        access.abac_condition("resource.type", "==", "record"),
        access.abac_condition("environment.hour", ">=", 8),
        access.abac_condition("environment.hour", "<=", 18),
    ],
)
OTHER_WARD = access.abac_rule(
    "Deny", [access.abac_condition("subject.ward", "!=", "resource.ward_of_record")]
)
BLOCKED = access.abac_rule("Deny", [access.abac_condition("subject.id", "in", {"mallory"})])


def request(**overrides):
    base = {
        "subject.id": "ann",
        "subject.role": "doctor",
        "subject.ward": "A",
        "resource.type": "record",
        "resource.ward_of_record": "A",
        "environment.hour": 10,
    }
    base.update(overrides)
    return base


def test_attributes_of_subject_resource_and_environment_decide():
    policy = access.abac_policy([DOCTOR_IN_HOURS], "deny-overrides")
    assert access.abac_decide(policy, request()).decision == "Permit"
    night = access.abac_decide(policy, request(**{"environment.hour": 23}))
    assert night.decision == "NotApplicable" and night.rule is None


def test_deny_overrides_stops_at_the_first_deny():
    policy = access.abac_policy([BLOCKED, DOCTOR_IN_HOURS], "deny-overrides")
    result = access.abac_decide(policy, request(**{"subject.id": "mallory"}))
    assert (result.decision, result.rule, result.evaluated) == ("Deny", 0, 1)
    assert access.abac_decide(policy, request()).evaluated == 2
    twice = access.abac_policy([DOCTOR_IN_HOURS, DOCTOR_IN_HOURS], "deny-overrides")
    assert access.abac_decide(twice, request()).rule == 0


def test_permit_overrides_and_first_applicable_choose_differently():
    rules = [BLOCKED, DOCTOR_IN_HOURS]
    req = request(**{"subject.id": "mallory"})
    permit = access.abac_decide(access.abac_policy(rules, "permit-overrides"), req)
    first = access.abac_decide(access.abac_policy(rules, "first-applicable"), req)
    assert (permit.decision, permit.rule) == ("Permit", 1)
    assert (first.decision, first.rule, first.evaluated) == ("Deny", 0, 1)
    deny_only = access.abac_policy([BLOCKED], "permit-overrides")
    assert access.abac_decide(deny_only, req).decision == "Deny"


def test_a_literal_is_compared_not_dereferenced():
    # "resource.ward_of_record" here is a string value, never another attribute
    policy = access.abac_policy([OTHER_WARD], "first-applicable")
    assert access.abac_decide(policy, request()).decision == "Deny"


def test_a_missing_or_mistyped_attribute_does_not_match():
    policy = access.abac_policy([DOCTOR_IN_HOURS], "deny-overrides")
    req = request()
    del req["environment.hour"]
    assert access.abac_decide(policy, req).decision == "NotApplicable"
    mistyped = request(**{"environment.hour": "ten"})
    assert access.abac_decide(policy, mistyped).decision == "NotApplicable"


def test_abac_inputs_are_validated():
    with pytest.raises(ValueError, match="operator"):
        access.abac_condition("subject.role", "~", "x")
    with pytest.raises(TypeError):
        access.abac_condition("subject.role", "in", "doctor")
    with pytest.raises(TypeError):
        access.abac_condition("environment.hour", ">=", True)
    with pytest.raises(TypeError, match="int"):
        access.abac_condition("environment.hour", ">=", "eight")
    with pytest.raises(TypeError, match="ABACCondition"):
        access.abac_rule("Permit", ["subject.role == doctor"])
    with pytest.raises(ValueError, match="effect"):
        access.abac_rule("Maybe", [])
    with pytest.raises(ValueError, match="combining"):
        access.abac_policy([], "majority")
    with pytest.raises(TypeError):
        access.abac_policy(["rule"], "deny-overrides")
