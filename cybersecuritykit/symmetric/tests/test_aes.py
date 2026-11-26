"""AES against the FIPS 197 vectors, through the public API."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

sym = csk.symmetric
PLAIN = bytes.fromhex("00112233445566778899aabbccddeeff")


@pytest.mark.parametrize(
    ("key", "ciphertext"),
    [
        # FIPS 197, Appendix C.1-C.3.
        ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ],
)
def test_aes_matches_fips_197_appendix_c(key, ciphertext):
    k = bytes.fromhex(key)
    assert sym.aes_encrypt(PLAIN, k).hex() == ciphertext
    assert sym.aes_decrypt(bytes.fromhex(ciphertext), k) == PLAIN


def test_aes_matches_fips_197_appendix_b_and_key_expansion_a1():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    block = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    assert sym.aes_encrypt(block, key).hex() == "3925841d02dc09fbdc118597196a0b32"
    round_keys = sym.aes_key_expansion(key)
    assert len(round_keys) == 11
    assert round_keys[0] == key
    assert round_keys[10].hex() == "d014f9a8c9ee2589e13f0cc8b6630ca6"
    assert len(sym.aes_key_expansion(bytes(24))) == 13
    assert len(sym.aes_key_expansion(bytes(32))) == 15


def test_sbox_values_and_inverse():
    assert sym.AES_SBOX[0x00] == 0x63
    assert sym.AES_SBOX[0x01] == 0x7C
    assert sym.AES_SBOX[0x53] == 0xED
    assert sorted(sym.AES_SBOX) == list(range(256))
    assert all(sym.AES_INV_SBOX[sym.AES_SBOX[x]] == x for x in range(256))


@given(st.binary(min_size=16, max_size=16), st.binary(min_size=16, max_size=16), st.integers(1, 10))
def test_reduced_round_aes_round_trips(block, key, rounds):
    c = sym.aes_encrypt(block, key, rounds)
    assert sym.aes_decrypt(c, key, rounds) == block


def test_aes_cipher_object():
    cipher = sym.aes_cipher(bytes(range(16)))
    assert cipher.name == "AES-128" and cipher.block_size == 16
    assert cipher.encrypt(PLAIN).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert cipher.decrypt(cipher.encrypt(PLAIN)) == PLAIN
    assert sym.aes_cipher(bytes(16), rounds=4).name == "AES-128 (4 rounds)"


def test_aes_rejects_bad_inputs():
    with pytest.raises(ValueError, match="16, 24 or 32"):
        sym.aes_key_expansion(bytes(15))
    with pytest.raises(TypeError):
        sym.aes_encrypt(PLAIN, bytearray(16))
    with pytest.raises(ValueError, match="16 bytes"):
        sym.aes_encrypt(b"short", bytes(16))
    with pytest.raises(ValueError, match="rounds"):
        sym.aes_encrypt(PLAIN, bytes(16), 11)
    with pytest.raises(ValueError, match="rounds"):
        sym.aes_decrypt(PLAIN, bytes(16), 0)


def test_aes_master_key_inverts_the_schedule_and_rejects_bad_inputs():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    round_keys = sym.aes_key_expansion(key)
    assert all(sym.aes_master_key(round_keys[i], i) == key for i in range(11))
    with pytest.raises(ValueError, match="16 bytes"):
        sym.aes_master_key(bytes(15), 1)
    with pytest.raises(ValueError, match="round_index"):
        sym.aes_master_key(bytes(16), 11)
