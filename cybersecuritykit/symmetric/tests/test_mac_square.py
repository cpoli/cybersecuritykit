"""CBC-MAC forgery and the Square (integral) attack, through the public API."""

import random

import pytest

import cybersecuritykit as csk

sym = csk.symmetric
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def test_cbc_mac_equals_last_cbc_block_with_zero_iv():
    cipher = sym.aes_cipher(KEY)
    message = bytes(range(48))
    tag = sym.cbc_mac(cipher, message)
    assert tag == sym.cbc_encrypt(cipher, bytes(16), message)[-16:]
    # SP 800-38A F.2.1: the first CBC block is CBC-MAC of the first block.
    p1 = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    assert sym.cbc_mac(cipher, bytes(a ^ b for a, b in zip(p1, iv, strict=True))) == bytes.fromhex(
        "7649abac8119b246cee98e9b12e9197d"
    )


def test_cbc_mac_forgery_verifies_on_unprefixed_mac_only():
    cipher = sym.aes_cipher(KEY)
    m1, m2 = b"pay alice 10 EUR", b"pay mallory 1000" + b"0123456789abcdef"
    t1, t2 = sym.cbc_mac(cipher, m1), sym.cbc_mac(cipher, m2)
    forgery = sym.cbc_mac_forge(m1, t1, m2, t2)
    assert forgery.tag == t2
    assert forgery.message not in (m1, m2)
    assert len(forgery.message) == len(m1) + len(m2)
    assert sym.cbc_mac(cipher, forgery.message) == forgery.tag
    # Prefixing the length breaks the splice.
    p1 = sym.cbc_mac(cipher, m1, length_prefix=True)
    p2 = sym.cbc_mac(cipher, m2, length_prefix=True)
    spliced = sym.cbc_mac_forge(m1, p1, m2, p2)
    assert sym.cbc_mac(cipher, spliced.message, length_prefix=True) != spliced.tag


def test_cbc_mac_rejects_bad_inputs():
    cipher = sym.aes_cipher(KEY)
    with pytest.raises(ValueError, match="multiple"):
        sym.cbc_mac(cipher, b"short")
    with pytest.raises(ValueError, match="empty"):
        sym.cbc_mac(cipher, b"")
    with pytest.raises(ValueError, match="tag"):
        sym.cbc_mac_forge(b"a" * 16, b"t", b"b" * 16, b"u" * 16)
    with pytest.raises(ValueError, match="multiple"):
        sym.cbc_mac_forge(b"a" * 15, b"t" * 16, b"b" * 16, b"u" * 16)


def test_integral_property_holds_for_three_rounds_not_four():
    rng = random.Random(5)
    rest = rng.randbytes(15)
    texts3 = [sym.aes_encrypt(bytes([v]) + rest, KEY, rounds=3) for v in range(256)]
    texts4 = [sym.aes_encrypt(bytes([v]) + rest, KEY, rounds=4) for v in range(256)]
    assert sym.integral_sums(texts3) == bytes(16)
    assert sym.integral_sums(texts4) != bytes(16)
    with pytest.raises(ValueError, match="at least one"):
        sym.integral_sums([])
    with pytest.raises(ValueError, match="same length"):
        sym.integral_sums([b"ab", b"c"])


def test_square_attack_recovers_four_round_aes_key():
    def oracle(block: bytes) -> bytes:
        return sym.aes_encrypt(block, KEY, rounds=4)

    result = sym.square_attack(oracle, delta_sets=3, seed=2)
    assert result.key == KEY
    assert result.round_key == sym.aes_key_expansion(KEY)[4]
    assert result.delta_sets == 3
    assert len(result.candidates) == 16 and all(c == 1 for c in result.candidates)


def test_square_attack_with_one_set_is_ambiguous_and_rejects_bad_counts():
    def oracle(block: bytes) -> bytes:
        return sym.aes_encrypt(block, KEY, rounds=4)

    result = sym.square_attack(oracle, delta_sets=1, seed=2)
    assert result.key is None and result.round_key is None
    assert max(result.candidates) > 1
    with pytest.raises(ValueError, match="delta_sets"):
        sym.square_attack(oracle, delta_sets=0)
