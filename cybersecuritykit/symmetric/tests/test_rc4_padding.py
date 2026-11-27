"""RC4 and the FMS attack on WEP, and the CBC padding oracle, through the public API."""

import random
import zlib

import pytest

import cybersecuritykit as csk

sym = csk.symmetric
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def test_rc4_matches_published_vectors():
    # RFC 6229, key 0x0102030405, keystream offset 0.
    assert sym.rc4_keystream(bytes.fromhex("0102030405"), 16) == bytes.fromhex(
        "b2396305f03dc027ccc3524a0a1118a8"
    )
    # The classic Wikipedia vectors.
    assert sym.rc4_encrypt(b"Key", b"Plaintext") == bytes.fromhex("bbf316e8d940af0ad3")
    assert sym.rc4_encrypt(b"Wiki", b"pedia") == bytes.fromhex("1021bf0420")
    assert sym.rc4_encrypt(b"Secret", b"Attack at dawn") == bytes.fromhex(
        "45a01f645fc35b383552544b9bf5"
    )
    assert sym.rc4_encrypt(b"Key", sym.rc4_encrypt(b"Key", b"round trip")) == b"round trip"


def test_rc4_rejects_bad_keys():
    with pytest.raises(ValueError, match="key"):
        sym.rc4_keystream(b"", 4)
    with pytest.raises(ValueError, match="key"):
        sym.rc4_keystream(bytes(257), 4)
    with pytest.raises(ValueError, match="length"):
        sym.rc4_keystream(b"k", -1)


def test_wep_packet_carries_iv_and_crc32_icv():
    secret = b"\x13\x37\xc0\xde\x42"
    packet = sym.wep_encrypt(b"\x03\xff\x07", secret, b"\xaahello")
    assert packet.iv == b"\x03\xff\x07"
    plain = sym.rc4_encrypt(packet.iv + secret, packet.ciphertext)
    assert plain[:-4] == b"\xaahello"
    assert plain[-4:] == zlib.crc32(b"\xaahello").to_bytes(4, "little")
    with pytest.raises(ValueError, match="iv"):
        sym.wep_encrypt(b"\x00\x00", secret, b"x")


def test_fms_attack_recovers_wep_key_from_weak_ivs():
    secret = b"\x13\x37\xc0\xde\x42"
    ivs = sym.fms_weak_ivs(5)
    assert len(ivs) == 5 * 256 and ivs[0] == b"\x03\xff\x00"
    packets = [sym.wep_encrypt(iv, secret, b"\xaa\xaa\x03payload") for iv in ivs]
    result = sym.fms_attack(packets, key_length=5)
    assert result.key == secret
    assert result.packets == len(packets) and len(result.votes) == 5
    assert all(v >= 5 for v in result.votes)


def test_fms_attack_ignores_packets_that_do_not_help():
    secret = b"\x01\x02\x03"
    rng = random.Random(4)
    noise = [sym.wep_encrypt(rng.randbytes(3), secret, b"\xaa") for _ in range(50)]
    result = sym.fms_attack(noise, key_length=3)
    assert len(result.key) == 3 and result.packets == 50
    with pytest.raises(ValueError, match="at least one"):
        sym.fms_attack([], key_length=3)
    with pytest.raises(ValueError, match="key_length"):
        sym.fms_weak_ivs(0)


def test_padding_oracle_recovers_plaintext_without_the_key():
    cipher = sym.aes_cipher(KEY)
    oracle = sym.make_padding_oracle(cipher)
    iv = bytes(range(16))
    secret = b"Attack at dawn; bring the toy cipher."
    ciphertext = sym.cbc_encrypt(cipher, iv, sym.pkcs7_pad(secret, 16))
    assert oracle(iv, ciphertext) is True
    assert oracle(iv, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])) is False
    result = sym.padding_oracle_attack(oracle, iv, ciphertext, 16)
    assert result.plaintext == secret
    assert 0 < result.queries <= 256 * len(ciphertext) + len(ciphertext) // 16


def test_padding_oracle_survives_the_last_byte_false_positive():
    # Craft a block whose penultimate plaintext byte is 0x02, so a guess
    # that makes the last byte 0x02 also passes, and comes first.
    cipher = sym.aes_cipher(KEY)
    oracle = sym.make_padding_oracle(cipher)
    for value in range(256):
        block = bytes([value]) * 16
        intermediate = sym.aes_decrypt(block, KEY)
        if intermediate[-1] & 2:
            break
    plain = b"fourteen bytes\x02\x02"
    iv = bytes(a ^ b for a, b in zip(intermediate, plain, strict=True))
    result = sym.padding_oracle_attack(oracle, iv, block, 16)
    assert result.plaintext == b"fourteen bytes"


def test_padding_oracle_rejects_bad_inputs():
    oracle = sym.make_padding_oracle(sym.aes_cipher(KEY))
    with pytest.raises(ValueError, match="multiple"):
        sym.padding_oracle_attack(oracle, bytes(16), bytes(15), 16)
    with pytest.raises(ValueError, match="iv"):
        sym.padding_oracle_attack(oracle, bytes(8), bytes(16), 16)
    with pytest.raises(ValueError, match="block_size"):
        sym.padding_oracle_attack(oracle, b"", b"", 1)
    assert oracle(bytes(16), bytes(15)) is False


def test_attacks_reject_out_of_range_parameters():
    with pytest.raises(ValueError, match="first_plaintext_byte"):
        sym.fms_attack([sym.wep_encrypt(b"abc", b"k", b"x")], 1, first_plaintext_byte=256)
    with pytest.raises(ValueError, match="block_size"):
        sym.padding_oracle_attack(lambda iv, c: True, bytes(16), bytes(16), 256)
    with pytest.raises(ValueError, match="accepted no guess"):
        sym.padding_oracle_attack(lambda iv, c: False, bytes(16), bytes(16), 16)
