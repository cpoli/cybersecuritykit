"""Clark-Wilson well-formed transactions and separation of duty, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

LEDGER = access.clark_wilson_policy(
    certified={"transfer": {"alice_acct", "bob_acct"}, "approve": {"alice_acct", "bob_acct"}},
    authorized=[
        ("clerk", "transfer", {"alice_acct", "bob_acct"}),
        ("manager", "approve", {"alice_acct", "bob_acct"}),
    ],
)


@pytest.mark.parametrize(
    ("user", "tp", "cdis", "reason"),
    [
        ("clerk", "transfer", {"alice_acct", "bob_acct"}, "ok"),
        ("clerk", "transfer", {"alice_acct"}, "ok"),  # a subset of the authorized items
        ("clerk", "tamper", {"alice_acct"}, "uncertified"),  # rule E1
        ("clerk", "transfer", {"carol_acct"}, "uncertified"),
        ("manager", "transfer", {"alice_acct"}, "unauthorized"),  # rule E2
    ],
)
def test_requests_need_a_certified_procedure_and_an_authorized_user(user, tp, cdis, reason):
    decision = access.clark_wilson_check(LEDGER, user, tp, cdis)
    assert decision.reason == reason and decision.allowed is (reason == "ok")
    assert (decision.user, decision.tp) == (user, tp)


def test_a_user_holding_both_halves_of_a_duty_is_flagged():
    assert access.separation_of_duty_violations(LEDGER, ["transfer", "approve"]) == ()
    risky = access.clark_wilson_policy(
        certified={"transfer": {"a"}, "approve": {"a"}},
        authorized=[
            ("clerk", "transfer", {"a"}),
            ("clerk", "approve", {"a"}),
            ("boss", "approve", {"a"}),
        ],
    )
    assert access.separation_of_duty_violations(risky, ["transfer", "approve"]) == ("clerk",)


def test_certified_transfers_keep_the_ledger_valid():
    run = access.clark_wilson_run(
        LEDGER,
        {"alice_acct": 10, "bob_acct": 0},
        [
            ("clerk", "transfer", ("alice_acct", "bob_acct"), 4),
            ("clerk", "transfer", ("alice_acct", "bob_acct"), 20),  # overdraft: refused, no change
            ("manager", "transfer", ("bob_acct", "alice_acct"), 4),  # not authorized
        ],
    )
    assert dict(run.state) == {"alice_acct": 6, "bob_acct": 4}
    assert [d.reason for d in run.log] == ["ok", "ok", "unauthorized"]
    assert run.valid == (True, True, True)


def test_a_wrongly_certified_procedure_breaks_integrity():
    sloppy = access.clark_wilson_policy(
        certified={"tamper": {"alice_acct"}}, authorized=[("clerk", "tamper", {"alice_acct"})]
    )
    run = access.clark_wilson_run(
        sloppy, {"alice_acct": 10}, [("clerk", "tamper", ("alice_acct",), 1_000)]
    )
    assert dict(run.state) == {"alice_acct": 1_000} and run.valid == (False,)


def test_clark_wilson_inputs_are_validated():
    with pytest.raises(ValueError, match="certified"):
        access.clark_wilson_policy({"transfer": {"a"}}, [("clerk", "transfer", {"b"})])
    sloppy = access.clark_wilson_policy({"approve": {"a"}}, [("boss", "approve", {"a"})])
    with pytest.raises(ValueError, match="no implementation"):
        access.clark_wilson_run(sloppy, {"a": 1}, [("boss", "approve", ("a",), 1)])
    with pytest.raises(ValueError, match="unknown"):
        access.clark_wilson_run(
            LEDGER, {"alice_acct": 1}, [("clerk", "transfer", ("alice_acct", "x"), 1)]
        )
    with pytest.raises(ValueError):
        access.clark_wilson_run(
            LEDGER, {"alice_acct": 1}, [("clerk", "transfer", ("alice_acct", "bob_acct"), -1)]
        )
