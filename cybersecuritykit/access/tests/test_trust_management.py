"""PolicyMaker-style trust management, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

PAY = {"action": "pay", "amount_band": "small"}


def test_a_delegation_chain_reaches_the_local_policy():
    assertions = [
        access.assertion(access.POLICY, ["bank_key"], {"action": {"pay"}}),
        access.assertion("bank_key", ["branch_key"]),
        access.assertion("branch_key", ["alice_key"], {"amount_band": {"small"}}),
    ]
    result = access.compliance_check(assertions, ["alice_key"], PAY)
    assert result.complies
    assert result.used == (2, 1, 0)
    assert result.supporters == {"alice_key", "branch_key", "bank_key", access.POLICY}


def test_a_condition_that_does_not_match_breaks_the_chain():
    assertions = [
        access.assertion(access.POLICY, ["bank_key"]),
        access.assertion("bank_key", ["alice_key"], {"amount_band": {"small"}}),
    ]
    large = {"action": "pay", "amount_band": "large"}
    result = access.compliance_check(assertions, ["alice_key"], large)
    assert not result.complies and result.used == () and result.rounds == 1
    assert not access.compliance_check(assertions, ["alice_key"], {"action": "pay"}).complies


def test_a_threshold_needs_enough_cosigners():
    policy = [access.assertion(access.POLICY, ["k1", "k2", "k3"], threshold=2)]
    assert not access.compliance_check(policy, ["k1"], PAY).complies
    assert access.compliance_check(policy, ["k1", "k3"], PAY).complies


def test_a_credential_from_an_untrusted_key_does_not_help():
    assertions = [
        access.assertion(access.POLICY, ["bank_key"]),
        access.assertion("mallory_key", ["alice_key"]),
    ]
    result = access.compliance_check(assertions, ["alice_key"], PAY)
    assert not result.complies
    assert result.supporters == {"alice_key", "mallory_key"}


def test_assertion_order_changes_the_rounds_but_not_the_answer():
    forward = [
        access.assertion(access.POLICY, ["a"]),
        access.assertion("a", ["b"]),
        access.assertion("b", ["c"]),
    ]
    backward = list(reversed(forward))
    slow = access.compliance_check(forward, ["c"], PAY)
    fast = access.compliance_check(backward, ["c"], PAY)
    assert slow.complies and fast.complies
    assert (slow.rounds, fast.rounds) == (4, 2)


def test_assertions_are_validated():
    with pytest.raises(ValueError):
        access.assertion("k", ["a"], threshold=2)
    with pytest.raises(ValueError, match="licensee"):
        access.assertion("k", [])
    with pytest.raises(TypeError):
        access.compliance_check(["not an assertion"], ["a"], PAY)
