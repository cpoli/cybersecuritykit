"""Toy Diffie-Hellman, the man in the middle and discrete logarithms."""

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk
from cybersecuritykit.protocols.utils import encode_int, is_probable_prime, transcript

protocols = csk.protocols


def test_textbook_exchange_matches_the_classic_example():
    # p = 23, g = 5, a = 6, b = 15: A = 8, B = 19 and the shared secret is 2.
    group = protocols.DHGroup(23, 11, 5)
    alice = protocols.dh_keypair(group, private=6)
    bob = protocols.dh_keypair(group, private=15)
    assert (alice.public, bob.public) == (8, 19)
    assert protocols.dh_shared_secret(alice, bob.public) == 2
    assert protocols.dh_shared_secret(bob, alice.public) == 2


def test_generated_group_is_a_safe_prime_subgroup():
    group = protocols.dh_group(48, seed=3)
    assert group.bits == 48
    assert group.p == 2 * group.q + 1
    assert is_probable_prime(group.p) and is_probable_prime(group.q)
    assert pow(group.g, group.q, group.p) == 1 and group.g != 1
    assert protocols.dh_group(48, seed=3) == group
    with pytest.raises(ValueError):
        protocols.dh_group(8)


@settings(max_examples=25, deadline=None)
@given(st.integers(0, 10_000), st.integers(0, 10_000))
def test_both_sides_agree(seed_a, seed_b):
    group = protocols.dh_group(32, seed=1)
    alice = protocols.dh_keypair(group, seed=seed_a)
    bob = protocols.dh_keypair(group, seed=seed_b)
    assert 1 <= alice.private < group.q
    assert protocols.dh_shared_secret(alice, bob.public) == protocols.dh_shared_secret(
        bob, alice.public
    )


def test_degenerate_public_values_are_rejected():
    group = protocols.dh_group(32, seed=1)
    alice = protocols.dh_keypair(group)
    for bad in (0, 1, group.p - 1, group.p):
        with pytest.raises(ValueError, match="public value"):
            protocols.dh_shared_secret(alice, bad)
    with pytest.raises(ValueError, match="private"):
        protocols.dh_keypair(group, private=group.p - 1)


def test_unauthenticated_exchange_falls_to_the_man_in_the_middle():
    result = protocols.dh_mitm(seed=4)
    assert result.compromised
    assert result.alice_secret != result.bob_secret
    assert not result.detected
    assert [(m.sender, m.receiver) for m in result.transcript] == [
        ("A", "M"),
        ("M", "B"),
        ("B", "M"),
        ("M", "A"),
    ]


def test_signed_public_values_expose_the_swap():
    result = protocols.dh_mitm(authenticated=True, seed=4)
    assert result.detected
    assert not result.compromised
    assert any("sig" in m.label for m in result.transcript)


def test_baby_step_giant_step_finds_small_logarithms():
    group = protocols.dh_group(24, seed=2)
    x = 1234567 % group.q
    result = protocols.discrete_log(group, pow(group.g, x, group.p))
    assert result.success and result.exponent == x
    assert result.steps <= 2 * (math.isqrt(group.q) + 1)


def test_discrete_log_gives_up_at_its_budget():
    group = protocols.dh_group(40, seed=2)
    h = pow(group.g, group.q - 3, group.p)
    result = protocols.discrete_log(group, h, budget=1000)
    assert not result.success and result.exponent is None
    assert result.steps == 1000 and result.budget == 1000
    small = protocols.dh_group(24, seed=2)
    m = math.isqrt(small.q - 1) + 1
    giant = protocols.discrete_log(small, pow(small.g, small.q - 1, small.p), budget=m + 1)
    assert not giant.success and giant.steps == m + 1
    tight = protocols.discrete_log(group, h, budget=2_000_000)
    assert tight.success and tight.exponent == group.q - 3
    with pytest.raises(ValueError):
        protocols.discrete_log(group, 0)


def test_discrete_log_reports_a_value_outside_the_subgroup():
    group = protocols.DHGroup(23, 11, 4)
    result = protocols.discrete_log(group, 5)  # 5 is not a power of 4 mod 23
    assert not result.success


def test_trace_helpers():
    assert transcript([("A", "B", "x")])[0].step == 1
    assert encode_int(65536) == b"\x01\x00\x00"
