"""Cipher-suite rollback (SSL 2.0 vs 3.0) and the Logjam export downgrade."""

import pytest

import cybersecuritykit as csk

protocols = csk.protocols
STRONG = protocols.CIPHER_SUITES[0]


def test_suites_run_strongest_first_with_export_suites_last():
    suites = protocols.CIPHER_SUITES
    assert "EXPORT" not in STRONG and "EXPORT" in suites[-1]


def test_honest_negotiation_picks_the_best_common_suite():
    result = protocols.ssl_negotiate(attacker=False)
    assert result.chosen == STRONG and result.received == result.offered
    assert not result.downgraded and not result.detected


def test_ssl2_rollback_goes_unnoticed():
    result = protocols.ssl_negotiate(version=2)
    assert result.chosen is not None and "EXPORT" in result.chosen
    assert result.downgraded and not result.detected
    assert all("EXPORT" in s for s in result.received)


def test_ssl3_finished_messages_catch_the_rewrite():
    result = protocols.ssl_negotiate(version=3)
    assert result.detected and not result.downgraded and result.chosen is None
    assert result.transcript[-1].label.startswith("alert")


def test_attacker_leaves_an_offer_without_export_suites_alone():
    strong_only = [s for s in protocols.CIPHER_SUITES if "EXPORT" not in s]
    result = protocols.ssl_negotiate(strong_only, version=2)
    assert result.received == result.offered and not result.downgraded


def test_negotiation_validates_inputs():
    with pytest.raises(ValueError, match="common"):
        protocols.ssl_negotiate(["A"], ["B"])
    with pytest.raises(ValueError, match="version"):
        protocols.ssl_negotiate(version=1)


def test_logjam_breaks_a_small_export_group():
    result = protocols.logjam_attack(export_bits=32, seed=6)
    assert result.success and not result.aborted
    assert result.group_bits == 32
    assert result.dlog is not None and result.dlog.success
    assert result.transcript[-1].label == "Finished (forged)"


def test_logjam_fails_when_the_dlog_exceeds_the_budget():
    result = protocols.logjam_attack(export_bits=40, budget=10_000, seed=6)
    assert not result.success and not result.aborted
    assert result.dlog is not None and not result.dlog.success
    assert result.dlog.steps <= 10_000


def test_clients_that_refuse_small_groups_abort():
    result = protocols.logjam_attack(export_bits=32, min_group_bits=64, seed=6)
    assert result.aborted and not result.success and result.dlog is None
    assert len(result.transcript) == 4
