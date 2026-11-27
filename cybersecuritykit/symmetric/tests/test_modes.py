"""Modes of operation against FIPS 81 and SP 800-38A, through the public API."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

sym = csk.symmetric
DES = sym.des_cipher(0x0123456789ABCDEF)
IV = bytes.fromhex("1234567890abcdef")
NOW = b"Now is the time for all "
AES = sym.aes_cipher(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
SP_PLAIN = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")


def test_ecb_and_cbc_match_fips_81_appendix_b():
    ecb = sym.ecb_encrypt(DES, NOW)
    assert ecb.hex() == "3fa40e8a984d48156a271787ab8883f9893d51ec4b563b53"
    assert sym.ecb_decrypt(DES, ecb) == NOW
    cbc = sym.cbc_encrypt(DES, IV, NOW)
    assert cbc.hex() == "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6"
    assert sym.cbc_decrypt(DES, IV, cbc) == NOW


def test_aes_modes_match_sp_800_38a():
    # NIST SP 800-38A, F.1.1, F.2.1, F.3.13, F.4.1, F.5.1 (first two blocks).
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    assert sym.ecb_encrypt(AES, SP_PLAIN).hex() == (
        "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
    )
    assert sym.cbc_encrypt(AES, iv, SP_PLAIN).hex() == (
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
    )
    assert sym.cfb_encrypt(AES, iv, SP_PLAIN).hex() == (
        "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"
    )
    assert sym.ofb_encrypt(AES, iv, SP_PLAIN).hex() == (
        "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"
    )
    counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    assert sym.ctr_encrypt(AES, counter, SP_PLAIN).hex() == (
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
    )


@given(st.binary(max_size=40))
def test_stream_modes_round_trip_any_length(message):
    for enc, dec in (
        (sym.cfb_encrypt, sym.cfb_decrypt),
        (sym.ofb_encrypt, sym.ofb_decrypt),
        (sym.ctr_encrypt, sym.ctr_decrypt),
    ):
        assert dec(DES, IV, enc(DES, IV, message)) == message


def test_ctr_counter_wraps_around():
    top = b"\xff" * 8
    out = sym.ctr_encrypt(DES, top, bytes(16))
    assert out[8:] == DES.encrypt(bytes(8))


@given(st.binary(max_size=40))
def test_pkcs7_round_trips(message):
    padded = sym.pkcs7_pad(message, 8)
    assert len(padded) % 8 == 0 and len(padded) > len(message)
    assert sym.pkcs7_unpad(padded, 8) == message


def test_pkcs7_examples_and_errors():
    assert sym.pkcs7_pad(b"YELLOW SUBMARINE", 20) == b"YELLOW SUBMARINE\x04\x04\x04\x04"
    assert sym.pkcs7_pad(bytes(8), 8)[8:] == b"\x08" * 8
    for bad in (b"abc\x00", b"abc\x05", b"ab\x01\x02", b"", b"abcdefg"):
        with pytest.raises(ValueError, match="padding"):
            sym.pkcs7_unpad(bad, 4)
    with pytest.raises(ValueError, match="block_size"):
        sym.pkcs7_pad(b"", 256)


def test_repeated_blocks_counts_ecb_leaks():
    message = bytes(8) * 3 + bytes(range(8))
    assert sym.repeated_blocks(sym.ecb_encrypt(DES, message), 8) == 2
    assert sym.repeated_blocks(sym.cbc_encrypt(DES, IV, message), 8) == 0


def test_modes_reject_bad_inputs():
    with pytest.raises(ValueError, match="multiple of 8"):
        sym.ecb_encrypt(DES, b"abc")
    with pytest.raises(ValueError, match="multiple of 8"):
        sym.cbc_decrypt(DES, IV, b"abc")
    with pytest.raises(ValueError, match="iv must be 8 bytes"):
        sym.cbc_encrypt(DES, b"short", NOW)
    with pytest.raises(TypeError):
        sym.ofb_encrypt(DES, IV, bytearray(8))
    with pytest.raises(ValueError, match="multiple of 8"):
        sym.repeated_blocks(b"abc", 8)
