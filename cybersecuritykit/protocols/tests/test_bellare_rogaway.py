"""Reflection attacks and Bellare-Rogaway matching conversations."""

import cybersecuritykit as csk

protocols = csk.protocols


def test_honest_run_is_accepted_with_a_matching_conversation():
    result = protocols.reflection_attack(attacker=False, seed=5)
    assert result.accepted and result.matching
    assert result.sessions == 2 and len(result.transcript) == 3


def test_reflection_fools_alice_without_bob_taking_part():
    result = protocols.reflection_attack(seed=5)
    assert result.accepted and not result.matching
    assert result.sessions == 2
    assert len(result.transcript) == 5
    assert result.transcript[1].label == result.transcript[0].label  # Na reflected back
    assert {m.sender for m in result.transcript} == {"A", "M(B)"}


def test_naming_the_sender_inside_the_mac_stops_the_reflection():
    result = protocols.reflection_attack(bind_identities=True, seed=5)
    assert not result.accepted and not result.matching
    assert len(result.transcript) == 4
    assert "A" in result.transcript[2].label
    honest = protocols.reflection_attack(bind_identities=True, attacker=False, seed=5)
    assert honest.accepted and honest.matching
