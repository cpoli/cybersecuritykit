"""Toy RSA, PKCS #1 v1.5 and Bleichenbacher's attack through the public API of
cybersecuritykit.protocols."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

protocols = csk.protocols


def test_textbook_key_matches_the_classic_worked_example():
    # p = 61, q = 53, e = 17: the example in Rivest, Shamir and Adleman's
    # lineage of textbooks, with d = 2753 and 65 -> 2790.
    keys = protocols.rsa_key(61, 53, e=17)
    assert keys.public == protocols.RSAPublicKey(3233, 17)
    assert keys.private.d == 2753
    assert protocols.rsa_encrypt(keys.public, 65) == 2790
    assert protocols.rsa_decrypt(keys.private, 2790) == 65
    assert protocols.rsa_decrypt(keys.private, 2790, crt=True) == 65
    assert (keys.private.dp, keys.private.dq, keys.private.q_inv) == (53, 49, 38)
    assert keys.private.public == keys.public


def test_rsa_key_validates_its_primes_and_exponent():
    with pytest.raises(ValueError, match="distinct primes"):
        protocols.rsa_key(61, 61)
    with pytest.raises(ValueError, match="distinct primes"):
        protocols.rsa_key(61, 55)
    with pytest.raises(ValueError, match="invertible"):
        protocols.rsa_key(61, 53, e=3)  # gcd(3, 60 * 52) = 3
    with pytest.raises(ValueError):
        protocols.rsa_key(61, 53, e=1)


def test_keygen_is_seeded_and_sized():
    keys = protocols.rsa_keygen(128, seed=1)
    assert keys == protocols.rsa_keygen(128, seed=1)
    assert keys != protocols.rsa_keygen(128, seed=2)
    assert keys.public.bits == 128 and keys.public.byte_length == 16
    assert keys.private.p * keys.private.q == keys.public.n
    assert keys.public.e == 65537
    with pytest.raises(ValueError):
        protocols.rsa_keygen(15)
    with pytest.raises(TypeError):
        protocols.rsa_keygen(64, seed="1")  # type: ignore[arg-type]


def test_small_exponent_keygen_retries_until_e_is_invertible():
    keys = protocols.rsa_keygen(32, e=3, seed=0)
    phi = (keys.private.p - 1) * (keys.private.q - 1)
    assert keys.private.d * 3 % phi == 1


@settings(max_examples=30)
@given(st.integers(min_value=0, max_value=2**64))
def test_encryption_round_trips_with_and_without_crt(m):
    keys = protocols.rsa_keygen(96, seed=3)
    c = protocols.rsa_encrypt(keys.public, m)
    assert protocols.rsa_decrypt(keys.private, c) == m
    assert protocols.rsa_decrypt(keys.private, c, crt=True) == m


def test_raw_operations_reject_out_of_range_values():
    keys = protocols.rsa_key(61, 53, e=17)
    with pytest.raises(ValueError):
        protocols.rsa_encrypt(keys.public, 3233)
    with pytest.raises(ValueError):
        protocols.rsa_decrypt(keys.private, -1)
    with pytest.raises(ValueError, match="modulus"):
        protocols.rsa_decrypt(keys.private, 3233, crt=True)


def test_signatures_verify_and_fail_on_another_message():
    keys = protocols.rsa_keygen(128, seed=4)
    signature = protocols.rsa_sign(keys.private, b"g^x, g^y")
    assert protocols.rsa_verify(keys.public, b"g^x, g^y", signature)
    assert not protocols.rsa_verify(keys.public, b"g^y, g^x", signature)
    assert not protocols.rsa_verify(keys.public, b"g^x, g^y", keys.public.n + signature)
    assert not protocols.rsa_verify(keys.public, b"g^x, g^y", -1)


def test_pkcs1_padding_has_the_v15_shape_and_round_trips():
    keys = protocols.rsa_keygen(128, seed=5)
    c = protocols.pkcs1_encrypt(keys.public, b"hi", seed=9)
    padded = protocols.rsa_decrypt(keys.private, c).to_bytes(16, "big")
    assert padded[:2] == b"\x00\x02"
    assert padded[-3:] == b"\x00hi"
    assert 0 not in padded[2:-3] and len(padded[2:-3]) >= 8
    assert protocols.pkcs1_decrypt(keys.private, c) == b"hi"
    assert protocols.pkcs1_conforming(keys.private, c)
    assert protocols.pkcs1_conforming(keys.private, c, strict=True)


def test_pkcs1_rejects_messages_that_leave_less_than_eight_padding_bytes():
    keys = protocols.rsa_keygen(128, seed=5)
    protocols.pkcs1_encrypt(keys.public, b"12345")
    with pytest.raises(ValueError, match="too long"):
        protocols.pkcs1_encrypt(keys.public, b"123456")


def test_strict_oracle_checks_the_padding_string_and_separator():
    keys = protocols.rsa_key(4294967291, 4294967279)  # 64-bit modulus, 8 bytes
    n = keys.public.n

    def enc(block: bytes) -> int:
        return protocols.rsa_encrypt(keys.public, int.from_bytes(block, "big") % n)

    no_separator = b"\x00\x02" + b"\x01" * 6
    short_padding = b"\x00\x02\x01\x00\x01\x01\x01\x01"
    assert protocols.pkcs1_conforming(keys.private, enc(no_separator))
    assert not protocols.pkcs1_conforming(keys.private, enc(no_separator), strict=True)
    assert not protocols.pkcs1_conforming(keys.private, enc(short_padding), strict=True)
    with pytest.raises(ValueError, match="padding"):
        protocols.pkcs1_decrypt(keys.private, enc(short_padding))
    assert not protocols.pkcs1_conforming(keys.private, enc(b"\x00\x01" + b"\x01" * 6))


def test_bleichenbacher_recovers_the_message_from_a_padding_oracle():
    keys = protocols.rsa_keygen(128, seed=7)
    c = protocols.pkcs1_encrypt(keys.public, b"key", seed=1)
    result = protocols.bleichenbacher_attack(
        keys.public, c, lambda x: protocols.pkcs1_conforming(keys.private, x)
    )
    assert result.success
    assert result.message == b"key"
    assert result.plaintext == protocols.rsa_decrypt(keys.private, c)
    assert result.queries > 1000
    assert result.interval_bits[-1] == 0
    assert 50 < result.interval_bits[0] < 8 * (keys.public.byte_length - 2)
    assert list(result.interval_bits) == sorted(result.interval_bits, reverse=True)
    assert len(result.interval_bits) == result.iterations


def test_bleichenbacher_blinds_a_ciphertext_that_is_not_conforming():
    keys = protocols.rsa_keygen(96, seed=8)
    c = protocols.rsa_encrypt(keys.public, 123456789)
    result = protocols.bleichenbacher_attack(
        keys.public, c, lambda x: protocols.pkcs1_conforming(keys.private, x), seed=3
    )
    assert result.success and result.plaintext == 123456789
    assert result.message is None  # the plaintext was never PKCS #1 padded


def test_bleichenbacher_recovers_messages_under_many_keys():
    for seed in range(12):
        keys = protocols.rsa_keygen(96, seed=seed)
        c = protocols.pkcs1_encrypt(keys.public, b"!", seed=seed)
        result = protocols.bleichenbacher_attack(
            keys.public, c, lambda x, k=keys: protocols.pkcs1_conforming(k.private, x)
        )
        assert result.success and result.message == b"!"


def test_bleichenbacher_stops_at_its_query_budget():
    keys = protocols.rsa_keygen(128, seed=7)
    c = protocols.pkcs1_encrypt(keys.public, b"key", seed=1)
    result = protocols.bleichenbacher_attack(
        keys.public, c, lambda x: protocols.pkcs1_conforming(keys.private, x), max_queries=500
    )
    assert not result.success
    assert result.plaintext is None and result.message is None
    assert result.queries == 500
    with pytest.raises(ValueError):
        protocols.bleichenbacher_attack(keys.public, c, lambda x: True, max_queries=0)
