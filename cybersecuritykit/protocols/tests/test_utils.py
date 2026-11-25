"""Helpers in cybersecuritykit.protocols.utils: primes, symmetric sealing and HKDF."""

import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cybersecuritykit.protocols.utils import (
    hkdf,
    is_probable_prime,
    keystream,
    open_box,
    pack,
    random_prime,
    safe_prime,
    seal_box,
    unpack,
)


def test_primality_matches_trial_division_below_two_thousand():
    def slow(n):
        return n > 1 and all(n % d for d in range(2, int(n**0.5) + 1))

    assert [n for n in range(2000) if is_probable_prime(n)] == [
        n for n in range(2000) if slow(n)
    ]


def test_primality_rejects_carmichael_numbers_and_accepts_a_mersenne_prime():
    assert not any(is_probable_prime(n) for n in (561, 1105, 1729, 2465, 2821, 6601))
    assert is_probable_prime(2**61 - 1)
    assert not is_probable_prime(2**61 + 1)


def test_random_prime_has_the_requested_size_and_top_bits():
    p = random_prime(40, random.Random(1))
    assert is_probable_prime(p) and p.bit_length() == 40
    assert p >> 38 == 0b11


def test_safe_prime_is_twice_a_prime_plus_one():
    p = safe_prime(24, random.Random(3))
    assert p.bit_length() == 24
    assert is_probable_prime(p) and is_probable_prime((p - 1) // 2)


def test_prime_sizes_are_validated():
    with pytest.raises(ValueError):
        random_prime(2, random.Random(0))
    with pytest.raises(ValueError):
        safe_prime(3, random.Random(0))


def test_hkdf_matches_rfc_5869_test_case_1():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = hkdf(ikm, salt=salt, info=info, length=42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def test_hkdf_matches_rfc_5869_test_case_3_with_empty_salt_and_info():
    okm = hkdf(bytes.fromhex("0b" * 22), length=42)
    assert okm.hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8"
    )


def test_hkdf_rejects_lengths_beyond_255_blocks():
    with pytest.raises(ValueError):
        hkdf(b"k", length=255 * 32 + 1)
    with pytest.raises(TypeError):
        hkdf("k", length=4)  # type: ignore[arg-type]


@given(st.binary(min_size=1, max_size=32), st.binary(max_size=200), st.binary(max_size=12))
def test_seal_then_open_round_trips(key, plaintext, nonce):
    assert open_box(key, seal_box(key, plaintext, nonce)) == plaintext


def test_open_rejects_a_flipped_bit_or_a_wrong_key():
    box = seal_box(b"key", b"attack at dawn", b"n1")
    tampered = box[:-1] + bytes([box[-1] ^ 1])
    with pytest.raises(ValueError, match="authentication"):
        open_box(b"key", tampered)
    with pytest.raises(ValueError, match="authentication"):
        open_box(b"other", box)
    with pytest.raises(ValueError, match="short"):
        open_box(b"key", b"\x00")


def test_keystream_is_deterministic_and_nonce_dependent():
    assert keystream(b"k", b"n", 70) == keystream(b"k", b"n", 70)
    assert keystream(b"k", b"n", 70)[:5] == keystream(b"k", b"n", 5)
    assert keystream(b"k", b"m", 5) != keystream(b"k", b"n", 5)


@given(st.lists(st.binary(max_size=40), max_size=6))
def test_pack_then_unpack_round_trips(fields):
    assert unpack(pack(*fields)) == tuple(fields)


def test_unpack_rejects_truncated_data():
    with pytest.raises(ValueError):
        unpack(pack(b"hello")[:-1])
    with pytest.raises(ValueError):
        unpack(b"\x00")


def test_primality_rejects_non_integers():
    with pytest.raises(TypeError):
        is_probable_prime(7.0)  # type: ignore[arg-type]
