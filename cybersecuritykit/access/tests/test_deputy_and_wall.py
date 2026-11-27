"""Hardy's confused deputy and the Brewer-Nash Chinese wall, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

DATASETS = {"bank_a.ledger": "BankA", "bank_b.ledger": "BankB", "oil_a.reserves": "OilA"}
CONFLICTS = {"BankA": "banks", "BankB": "banks", "OilA": "oil"}


def test_ambient_authority_lets_the_compiler_overwrite_the_billing_file():
    m = access.hardy_matrix()
    result = access.confused_deputy(m, "user", "compiler", "SYSX/BILL", mode="acl")
    assert result.written and result.authority == "deputy" and result.misused
    assert not access.matrix_allows(m, "user", "SYSX/BILL", "write")


def test_passing_a_capability_removes_the_confusion():
    m = access.hardy_matrix()
    result = access.confused_deputy(m, "user", "compiler", "SYSX/BILL", mode="capability")
    assert not result.written and result.authority == "caller" and not result.misused
    ok = access.confused_deputy(m, "user", "compiler", "user/out", mode="capability")
    assert ok.written and not ok.misused


def test_a_legitimate_output_file_is_written_in_both_designs():
    m = access.hardy_matrix()
    assert access.confused_deputy(m, "user", "compiler", "user/out", mode="acl").written
    assert not access.confused_deputy(m, "user", "compiler", "user/out", mode="acl").misused


def test_the_deputy_must_be_invocable_and_the_mode_known():
    m = access.hardy_matrix()
    with pytest.raises(PermissionError, match="execute"):
        access.confused_deputy(m, "compiler", "user", "user/out")
    with pytest.raises(ValueError, match="mode"):
        access.confused_deputy(m, "user", "compiler", "user/out", mode="rbac")


def test_the_wall_blocks_a_competitor_once_a_bank_has_been_read():
    result = access.chinese_wall(
        [
            ("alice", "bank_a.ledger", "read"),
            ("alice", "oil_a.reserves", "read"),  # another conflict class: fine
            ("alice", "bank_b.ledger", "read"),  # competitor of BankA: blocked
            ("alice", "bank_a.ledger", "read"),
        ],
        DATASETS,
        CONFLICTS,
    )
    assert result.decisions == (True, True, False, True)
    assert result.accessed["alice"] == ("BankA", "OilA")


def test_the_write_rule_stops_laundering_between_companies():
    result = access.chinese_wall(
        [
            ("alice", "bank_a.ledger", "read"),
            ("alice", "oil_a.reserves", "read"),
            ("alice", "bank_a.ledger", "write"),  # could copy OilA data into BankA
            ("bob", "bank_a.ledger", "read"),
            ("bob", "market.report", "read"),  # sanitized: no company, no restriction
            ("bob", "bank_a.ledger", "write"),
            ("bob", "bank_b.ledger", "write"),  # the read rule applies to writes too
        ],
        DATASETS,
        CONFLICTS,
        sanitized=["market.report"],
    )
    assert result.decisions == (True, True, False, True, True, True, False)
    assert result.accessed["bob"] == ("BankA",)


def test_chinese_wall_inputs_are_validated():
    with pytest.raises(ValueError, match="unknown object"):
        access.chinese_wall([("alice", "ghost", "read")], DATASETS, CONFLICTS)
    with pytest.raises(ValueError, match="mode"):
        access.chinese_wall([("alice", "bank_a.ledger", "copy")], DATASETS, CONFLICTS)
    with pytest.raises(ValueError, match="conflict class"):
        access.chinese_wall([], {"x": "Nowhere"}, CONFLICTS)
