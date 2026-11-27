"""Tests for the Bellcore fault attack and differential fault analysis."""

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel
KEY = bytes(range(16))


@pytest.fixture(scope="module")
def keys():
    return csk.protocols.rsa_keygen(128, seed=5)


def test_one_faulty_signature_factors_the_modulus(keys):
    sign = sc.faulty_crt_signer(keys.private, seed=1)
    faulty = sign(1234)
    assert pow(faulty, keys.public.e, keys.public.n) != 1234
    result = sc.bdl_fault_attack(keys.public, 1234, faulty)
    assert (
        result.success and result.queries == 1 and result.factor in (keys.private.p, keys.private.q)
    )


def test_original_bellcore_attack_uses_a_correct_signature_too(keys):
    faulty = sc.faulty_crt_signer(keys.private, seed=2)(99)
    correct = pow(99, keys.private.d, keys.public.n)
    result = sc.bdl_fault_attack(keys.public, 99, faulty, correct)
    assert result.success and result.queries == 2


def test_a_correct_signature_reveals_nothing(keys):
    correct = pow(99, keys.private.d, keys.public.n)
    result = sc.bdl_fault_attack(keys.public, 99, correct)
    assert not result.success and result.factor == 1


def test_fault_inputs_are_validated(keys):
    with pytest.raises(ValueError, match="smaller than the modulus"):
        sc.faulty_crt_signer(keys.private)(keys.public.n)
    with pytest.raises(ValueError, match="smaller than the modulus"):
        sc.bdl_fault_attack(keys.public, keys.public.n, 1)
    with pytest.raises(ValueError, match="16-byte block"):
        sc.aes_fault_device(KEY)(b"short")
    with pytest.raises(ValueError):
        sc.aes_fault_device(b"short")


def test_dfa_recovers_the_aes_key():
    device = sc.aes_fault_device(KEY, seed=3)
    runs = [device(bytes([i]) * 16) for i in range(120)]
    assert all(r.ciphertext == csk.symmetric.aes_encrypt(r.plaintext, KEY) for r in runs)
    result = sc.dfa_attack(runs)
    assert result.key == KEY and result.faults == 120
    assert all(len(c) == 1 for c in result.candidates)


def test_dfa_with_too_few_faults_leaves_candidates():
    device = sc.aes_fault_device(KEY, seed=3)
    result = sc.dfa_attack([device(bytes([i]) * 16) for i in range(5)])
    assert result.key is None and any(len(c) > 1 for c in result.candidates)


def test_dfa_ignores_runs_that_are_not_single_byte_faults():
    run = sc.aes_fault_device(KEY)(bytes(16))
    clean = sc.FaultyEncryption(run.plaintext, run.ciphertext, run.ciphertext)
    result = sc.dfa_attack([clean])
    assert all(len(c) == 256 for c in result.candidates)
