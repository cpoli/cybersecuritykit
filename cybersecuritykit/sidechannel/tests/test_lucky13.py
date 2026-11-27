"""Tests for the Lucky Thirteen timing padding oracle."""

import random

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel
ENC, MAC = bytes(range(16)), bytes(range(16, 32))
PAYLOAD = b"GET / HTTP/1.1\r\n"


@pytest.fixture(scope="module")
def record():
    return sc.tls_cbc_seal(ENC, MAC, PAYLOAD, seed=1)


def model_receiver(intermediate, noise=0.25, seed=0):
    """A fast stand-in: the timing behaviour of the real receiver, without AES."""
    rng = random.Random(seed)

    def receive(record):
        last = bytes(a ^ b for a, b in zip(intermediate, record[-32:-16], strict=True))
        pad = last[-1]
        valid = pad >= 1 and all(v == pad for v in last[-pad - 1 :])
        return (2.0 if valid else 3.0) + rng.gauss(0, noise)

    return receive


def test_sealed_record_decrypts_to_payload_mac_and_padding(record):
    plain = csk.symmetric.cbc_decrypt(csk.symmetric.aes_cipher(ENC), record[:16], record[16:])
    assert plain.startswith(PAYLOAD) and len(record) == 16 + 48
    assert plain[-1] == 11 and plain[-12:] == bytes([11]) * 12


def test_receiver_time_counts_mac_compressions(record):
    receive = sc.lucky13_receiver(ENC, MAC, noise=0)
    assert receive(record) == 2.0
    # 64 plaintext bytes: valid padding leaves 28 MAC'd bytes (2 compressions),
    # bad padding strips one byte and leaves 43 (3 compressions).
    longer = sc.tls_cbc_seal(ENC, MAC, bytes(28), seed=1)
    forged = longer[:-17] + bytes([longer[-17] ^ 15 ^ 3]) + longer[-16:]
    assert receive(longer) == 2.0 and receive(forged) == 3.0


def test_attack_with_known_line_ending_recovers_more_bytes(record):
    receive = sc.lucky13_receiver(ENC, MAC, seed=4)
    result = sc.lucky13_attack(
        receive, record[:16], record[16:32], count=6, known=b"\r\n", repeats=4
    )
    assert result.plaintext == b"/1.1\r\n" and result.queries == 4 * 256 * 4


def test_attack_from_scratch_uses_the_two_byte_search():
    secret = bytes(range(100, 116))
    result = sc.lucky13_attack(model_receiver(secret), bytes(16), bytes(16), count=3)
    assert result.plaintext == secret[-3:] and result.queries > 1 << 16


def test_two_byte_search_rules_out_the_02_02_trap():
    secret = bytes([0] * 13 + [2, 7, 9])
    result = sc.lucky13_attack(model_receiver(secret), bytes(16), bytes(16), count=1)
    assert result.plaintext == b"\x09"


def test_two_byte_search_falls_back_to_the_best_guess_without_confirmation():
    result = sc.lucky13_attack(lambda r: 3.0, bytes(16), bytes(16), repeats=1)
    assert len(result.plaintext) == 2


def test_lucky13_inputs_are_validated(record):
    receive = sc.lucky13_receiver(ENC, MAC)
    with pytest.raises(ValueError, match="whole blocks"):
        receive(record[:40])
    with pytest.raises(ValueError, match="whole blocks"):
        receive(record[:32])
    with pytest.raises(ValueError, match="16 bytes"):
        sc.tls_cbc_seal(b"k", MAC, b"")
    with pytest.raises(ValueError, match="16 bytes"):
        sc.lucky13_receiver(ENC, b"k")
    with pytest.raises(ValueError, match="16-byte block"):
        sc.lucky13_attack(receive, b"x", bytes(16))
    with pytest.raises(ValueError, match="at most 16"):
        sc.lucky13_attack(receive, bytes(16), bytes(16), count=17)
    with pytest.raises(ValueError, match="longer than count"):
        sc.lucky13_attack(receive, bytes(16), bytes(16), count=1, known=b"ab")
    with pytest.raises(ValueError):
        sc.lucky13_attack(receive, bytes(16), bytes(16), repeats=0)
