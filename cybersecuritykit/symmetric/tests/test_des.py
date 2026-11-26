"""DES against published vectors and its algebraic properties, through the public API."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

sym = csk.symmetric
MASK64 = (1 << 64) - 1


@pytest.mark.parametrize(
    ("key", "plaintext", "ciphertext"),
    [
        # The worked example usually traced through by hand (Grabbe).
        (0x133457799BBCDFF1, 0x0123456789ABCDEF, 0x85E813540F0AB405),
        # NIST SP 800-17, variable plaintext known-answer test, key 01..01.
        (0x0101010101010101, 0x8000000000000000, 0x95F8A5E5DD31D900),
        (0x0101010101010101, 0x4000000000000000, 0xDD7F121CA5015619),
        # FIPS 81, Appendix B, first ECB block of "Now is the time for all ".
        (0x0123456789ABCDEF, 0x4E6F772069732074, 0x3FA40E8A984D4815),
    ],
)
def test_des_matches_published_vectors(key, plaintext, ciphertext):
    assert sym.des_encrypt(plaintext, key) == ciphertext
    assert sym.des_decrypt(ciphertext, key) == plaintext


def test_key_schedule_first_subkey_from_the_worked_example():
    subkeys = sym.des_key_schedule(0x133457799BBCDFF1)
    assert len(subkeys) == 16
    assert subkeys[0] == 0b000110110000001011101111111111000111000001110010
    assert subkeys[15] == 0b110010110011110110001011000011100001011111110101


@settings(max_examples=25)
@given(st.integers(0, MASK64), st.integers(0, MASK64))
def test_complementation_property(key, plaintext):
    # E(~K, ~P) = ~E(K, P): the reason exhaustive search costs 2^55, not 2^56.
    assert (
        sym.des_encrypt(plaintext ^ MASK64, key ^ MASK64)
        == sym.des_encrypt(plaintext, key) ^ MASK64
    )


def test_weak_key_makes_encryption_an_involution():
    p = 0x0123456789ABCDEF
    weak = 0x0101010101010101
    assert sym.des_encrypt(sym.des_encrypt(p, weak), weak) == p
    assert len(set(sym.des_key_schedule(weak))) == 1


def test_parity_bits_are_ignored():
    p = 0x0123456789ABCDEF
    assert sym.des_encrypt(p, 0x0123456789ABCDEF) == sym.des_encrypt(p, 0x0022446688AACCEE)


def test_reduced_round_des_and_cipher_object():
    key = 0x133457799BBCDFF1
    for rounds in (1, 4, 16):
        c = sym.des_encrypt(0x0123456789ABCDEF, key, rounds)
        assert sym.des_decrypt(c, key, rounds) == 0x0123456789ABCDEF
    assert sym.des_encrypt(0, key, 4) != sym.des_encrypt(0, key)
    cipher = sym.des_cipher(key)
    assert cipher.block_size == 8
    assert cipher.encrypt(bytes.fromhex("0123456789abcdef")) == bytes.fromhex("85e813540f0ab405")
    assert cipher.decrypt(bytes.fromhex("85e813540f0ab405")) == bytes.fromhex("0123456789abcdef")


def test_des_rejects_bad_inputs():
    with pytest.raises(ValueError, match="block"):
        sym.des_encrypt(1 << 64, 0)
    with pytest.raises(ValueError, match="key"):
        sym.des_encrypt(0, 1 << 64)
    with pytest.raises(ValueError, match="rounds"):
        sym.des_key_schedule(0, 17)
    with pytest.raises(ValueError):
        sym.des_decrypt(0, 0, 0)
    with pytest.raises(ValueError, match="8 bytes"):
        sym.des_cipher(0).encrypt(b"short")
