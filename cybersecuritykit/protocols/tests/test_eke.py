"""Encrypted key exchange and offline dictionary attacks."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

protocols = csk.protocols
WORDS = ["123456", "password", "letmein", "dragon", "monkey", "sunshine"]


def test_same_password_agrees_on_a_key():
    run = protocols.eke_exchange("dragon", "dragon", seed=4)
    assert run.agreed and run.alice_key == run.bob_key
    assert len(run.transcript) == 4
    assert run.transcript[0].label == "A, P(g^a)"


@settings(max_examples=20, deadline=None)
@given(st.text(min_size=1, max_size=8), st.text(min_size=1, max_size=8))
def test_different_passwords_disagree(a, b):
    run = protocols.eke_exchange(a, b, seed=1)
    assert run.agreed == (a == b)


def test_eke_validates_passwords():
    with pytest.raises(ValueError):
        protocols.eke_exchange("", "x")


def test_challenge_response_login_falls_to_an_offline_guess():
    result = protocols.dictionary_attack(WORDS, "letmein", seed=2)
    assert result.protocol == "challenge-response"
    assert result.candidates == ("letmein",) and result.recovered == "letmein"
    assert result.tested == len(WORDS)


def test_password_outside_the_dictionary_is_not_found():
    result = protocols.dictionary_attack(WORDS, "Tr0ub4dor&3", seed=2)
    assert result.candidates == () and result.recovered is None


def test_eke_transcript_rules_out_no_guess():
    result = protocols.dictionary_attack(WORDS, "letmein", protocol="eke", seed=2)
    assert result.candidates == tuple(WORDS)
    assert result.recovered is None and result.tested == len(WORDS)


def test_dictionary_attack_validates_protocol():
    with pytest.raises(ValueError, match="protocol"):
        protocols.dictionary_attack(WORDS, "x", protocol="spake2")
