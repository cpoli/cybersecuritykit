"""GCM, Joux's forbidden attack and Sweet32, through the public API."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

sym = csk.symmetric
ONE = 1 << 127  # the field element 1 in GCM's reflected bit order
TC3_KEY = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
TC3_IV = bytes.fromhex("cafebabefacedbaddecaf888")
TC3_P = bytes.fromhex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
)
TC3_C = bytes.fromhex(
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
)


def test_gcm_matches_mcgrew_viega_test_cases_1_to_4():
    zero_key, zero_iv = bytes(16), bytes(12)
    tc1 = sym.gcm_encrypt(zero_key, zero_iv, b"")
    assert tc1.ciphertext == b"" and tc1.tag.hex() == "58e2fccefa7e3061367f1d57a4e7455a"
    tc2 = sym.gcm_encrypt(zero_key, zero_iv, bytes(16))
    assert tc2.ciphertext.hex() == "0388dace60b6a392f328c2b971b2fe78"
    assert tc2.tag.hex() == "ab6e47d42cec13bdf53a67b21257bddf"
    tc3 = sym.gcm_encrypt(TC3_KEY, TC3_IV, TC3_P)
    assert tc3.ciphertext == TC3_C and tc3.tag.hex() == "4d5c2af327cd64a62cf35abd2ba6fab4"
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    tc4 = sym.gcm_encrypt(TC3_KEY, TC3_IV, TC3_P[:60], aad)
    assert tc4.ciphertext == TC3_C[:60]
    assert tc4.tag.hex() == "5bc94fbc3221a5db94fae95ae7121a47"
    assert sym.gcm_decrypt(TC3_KEY, TC3_IV, tc4.ciphertext, tc4.tag, aad) == TC3_P[:60]


def test_gcm_decrypt_rejects_tampering():
    sealed = sym.gcm_encrypt(TC3_KEY, TC3_IV, b"attack at dawn", b"hdr")
    flipped = bytes([sealed.ciphertext[0] ^ 1]) + sealed.ciphertext[1:]
    with pytest.raises(ValueError, match="authentication failed"):
        sym.gcm_decrypt(TC3_KEY, TC3_IV, flipped, sealed.tag, b"hdr")
    with pytest.raises(ValueError, match="authentication failed"):
        sym.gcm_decrypt(TC3_KEY, TC3_IV, sealed.ciphertext, sealed.tag, b"HDR")
    with pytest.raises(ValueError, match="nonce"):
        sym.gcm_encrypt(TC3_KEY, bytes(16), b"x")
    with pytest.raises(ValueError, match="key"):
        sym.gcm_encrypt(bytes(8), TC3_IV, b"x")
    with pytest.raises(ValueError, match="tag"):
        sym.gcm_decrypt(TC3_KEY, TC3_IV, b"", b"short")


@given(st.integers(0, (1 << 128) - 1), st.integers(0, (1 << 128) - 1))
def test_gf128_multiplication_is_commutative_with_identity(x, y):
    assert sym.gf128_multiply(x, y) == sym.gf128_multiply(y, x)
    assert sym.gf128_multiply(x, ONE) == x
    assert sym.gf128_multiply(x, 0) == 0


def test_gf128_rejects_oversized_elements():
    with pytest.raises(ValueError, match="128 bits"):
        sym.gf128_multiply(1 << 128, 1)


def test_ghash_of_one_block_is_c_times_h_squared_plus_length_times_h():
    h = sym.aes_encrypt(bytes(16), TC3_KEY)
    c = bytes(range(16))
    hi, ci = int.from_bytes(h, "big"), int.from_bytes(c, "big")
    length = 128  # 0 bits of AAD, 128 bits of ciphertext
    expected = sym.gf128_multiply(sym.gf128_multiply(ci, hi) ^ length, hi)
    assert sym.ghash(h, b"", c) == expected.to_bytes(16, "big")
    with pytest.raises(ValueError, match="hash key"):
        sym.ghash(b"short", b"", c)


def test_forbidden_attack_forges_under_a_repeated_nonce():
    nonce = bytes(12)
    m1 = sym.gcm_encrypt(TC3_KEY, nonce, b"pay alice 10 EUR", b"v1")
    m2 = sym.gcm_encrypt(TC3_KEY, nonce, b"pay bob 20 EUR!!", b"v1")
    wanted = b"pay eve 9999 EUR"
    # The keystream also repeats, so the attacker can steer the plaintext.
    forged_c = bytes(
        a ^ b ^ c for a, b, c in zip(m1.ciphertext, b"pay alice 10 EUR", wanted, strict=True)
    )
    forgery = sym.gcm_forbidden_attack(
        m1.ciphertext, m1.tag, m2.ciphertext, m2.tag, forged_c, aad=b"v1"
    )
    assert forgery.hash_key == sym.aes_encrypt(bytes(16), TC3_KEY)
    assert sym.gcm_decrypt(TC3_KEY, nonce, forgery.ciphertext, forgery.tag, b"v1") == wanted


def test_forbidden_attack_fails_without_nonce_reuse_and_rejects_bad_inputs():
    m1 = sym.gcm_encrypt(TC3_KEY, bytes(12), b"A" * 16)
    m2 = sym.gcm_encrypt(TC3_KEY, b"\x01" * 12, b"B" * 16)
    forgery = sym.gcm_forbidden_attack(m1.ciphertext, m1.tag, m2.ciphertext, m2.tag, bytes(16))
    with pytest.raises(ValueError, match="authentication failed"):
        sym.gcm_decrypt(TC3_KEY, bytes(12), forgery.ciphertext, forgery.tag)
    with pytest.raises(ValueError, match="differ"):
        sym.gcm_forbidden_attack(m1.ciphertext, m1.tag, m1.ciphertext, m2.tag, bytes(16))
    with pytest.raises(ValueError, match="16 bytes"):
        sym.gcm_forbidden_attack(b"x", m1.tag, m2.ciphertext, m2.tag, bytes(16))


def test_sweet32_birthday_collisions_leak_the_secret_block():
    cipher = sym.feistel_cipher(sym.feistel_round_keys(8, 12, seed=3), 12)
    result = sym.sweet32_attack(cipher, b"pw!", blocks=20000, seed=1)
    assert result.blocks == 20000
    assert result.secret == b"pw!"
    assert result.collisions > 0
    assert abs(result.expected_collisions - 20000 * 19999 / 2**25) < 1e-10
    assert 0.3 < result.collisions / result.expected_collisions < 3


def test_sweet32_with_too_few_blocks_finds_nothing():
    cipher = sym.feistel_cipher(sym.feistel_round_keys(8, 12, seed=3), 12)
    result = sym.sweet32_attack(cipher, b"pw!", blocks=8, seed=1)
    assert result.secret is None and result.collisions == 0
    with pytest.raises(ValueError, match="secret"):
        sym.sweet32_attack(cipher, b"toolong", blocks=8)
    with pytest.raises(ValueError, match="blocks"):
        sym.sweet32_attack(cipher, b"pw!", blocks=1)
