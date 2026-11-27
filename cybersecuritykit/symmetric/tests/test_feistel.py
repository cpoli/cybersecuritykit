"""Feistel networks, Luby-Rackoff and the slide attack, through the public API."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

sym = csk.symmetric


def test_round_function_worked_by_hand():
    # x ^ k = 0x00, S(0) = E per nibble -> 0xEE, rotated left by 3 in 8 bits -> 0x77.
    assert sym.feistel_round_function(0x5A, 0x5A, 8) == 0x77


@given(st.integers(0, 0xFFFF), st.integers(0, 0xFFFF))
def test_round_key_is_recoverable_from_one_input_output_pair(x, k):
    y = sym.feistel_round_function(x, k, 16)
    assert sym.feistel_round_key(x, y, 16) == k


def test_one_round_swaps_halves_by_hand():
    # (L, R) -> (R, L ^ F(R, k))
    out = sym.feistel_encrypt(0x125A, (0x5A,), 8)
    assert out == (0x5A << 8) | (0x12 ^ 0x77)


@given(
    st.integers(0, 2**24 - 1),
    st.lists(st.integers(0, 0xFFF), min_size=1, max_size=8),
)
def test_feistel_decrypt_inverts_encrypt_even_though_f_is_arbitrary(block, keys):
    assert sym.feistel_decrypt(sym.feistel_encrypt(block, keys, 12), keys, 12) == block


def test_feistel_cipher_and_round_keys():
    keys = sym.feistel_round_keys(8, 12, seed=5)
    assert len(keys) == 8 and all(0 <= k < 2**12 for k in keys)
    cipher = sym.feistel_cipher(keys, 12)
    assert cipher.block_size == 3
    assert cipher.decrypt(cipher.encrypt(b"abc")) == b"abc"
    assert cipher.encrypt(b"abc") == sym.feistel_encrypt(0x616263, keys, 12).to_bytes(3, "big")


def test_luby_rackoff_three_rounds_resist_the_two_round_distinguisher():
    results = [sym.luby_rackoff_distinguisher(r, 8, trials=300, seed=7) for r in (1, 2, 3, 4)]
    assert [r.rounds for r in results] == [1, 2, 3, 4]
    assert results[0].feistel_accepts == results[1].feistel_accepts == 300
    assert results[0].advantage > 0.95 and results[1].advantage > 0.95
    assert abs(results[2].advantage) < 0.05 and abs(results[3].advantage) < 0.05
    assert results[2].random_accepts < 15 and results[2].trials == 300


def test_slide_attack_recovers_the_repeated_round_key():
    key = 0xA7
    for rounds in (4, 33):
        keys = (key,) * rounds
        result = sym.slide_attack(
            lambda p, keys=keys: sym.feistel_encrypt(p, keys, 8), 8, 1024, seed=2
        )
        assert result.key == key
        assert result.slid_pairs >= 1
        assert result.known_plaintexts == 1024


def test_slide_attack_reports_failure_without_slid_pairs():
    keys = sym.feistel_round_keys(4, 8, seed=1)  # independent round keys: nothing slides
    result = sym.slide_attack(lambda p, keys=keys: sym.feistel_encrypt(p, keys, 8), 8, 64, seed=3)
    assert result.key is None and result.slid_pairs == 0


def test_feistel_rejects_bad_inputs():
    with pytest.raises(ValueError, match="multiple of 4"):
        sym.feistel_round_function(0, 0, 6)
    with pytest.raises(ValueError, match="multiple of 4"):
        sym.feistel_encrypt(0, (0,), 40)
    with pytest.raises(ValueError, match="block"):
        sym.feistel_encrypt(1 << 16, (0,), 8)
    with pytest.raises(ValueError, match="round key"):
        sym.feistel_decrypt(0, (), 8)
    with pytest.raises(ValueError, match="round key"):
        sym.feistel_round_key(0, 1 << 8, 8)
    with pytest.raises(ValueError):
        sym.luby_rackoff_distinguisher(0)
    with pytest.raises(ValueError):
        sym.luby_rackoff_distinguisher(2, trials=0)
    with pytest.raises(ValueError):
        sym.slide_attack(lambda p: p, 8, 1)
