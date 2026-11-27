"""Tests for Kocher's timing attack and Brumley-Boneh's remote attack."""

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel


@pytest.fixture(scope="module")
def keys():
    return csk.protocols.rsa_keygen(48, seed=3)


def test_kocher_recovers_the_private_exponent(keys):
    device = sc.modexp_timing_device(keys.private, seed=1)
    result = sc.kocher_timing_attack(keys.public, device)
    assert result.success and result.exponent == keys.private.d
    assert result.queries == 2000 and len(result.margins) >= 1


def test_kocher_noiseless_device_is_deterministic(keys):
    device = sc.modexp_timing_device(keys.private, noise=0)
    assert device(12345) == device(12345)


def test_kocher_fails_on_pure_noise_and_reports_it(keys):
    device = sc.modexp_timing_device(keys.private, noise=1000.0, seed=2)
    result = sc.kocher_timing_attack(keys.public, device, messages=50)
    assert result.queries == 50
    assert result.success == (result.exponent == keys.private.d)


def test_kocher_with_two_messages_meets_empty_partitions(keys):
    device = sc.modexp_timing_device(keys.private, seed=1)
    result = sc.kocher_timing_attack(keys.public, device, messages=2)
    assert not result.success and 0.0 in result.margins


def test_kocher_tiny_key_ends_with_brute_forced_low_bits():
    tiny = csk.protocols.rsa_key(61, 53, e=17)
    result = sc.kocher_timing_attack(tiny.public, sc.modexp_timing_device(tiny.private, seed=0))
    assert result.success


def test_kocher_with_exponent_one_stops_at_once():
    key = csk.protocols.rsa_key(61, 53, e=17)
    public = csk.protocols.RSAPublicKey(n=key.public.n, e=1)
    result = sc.kocher_timing_attack(public, lambda m: 0.0, messages=10)
    assert result.success and result.exponent == 1 and result.margins == ()


def test_timing_devices_reject_bad_input(keys):
    device = sc.modexp_timing_device(keys.private)
    with pytest.raises(ValueError, match="smaller than the modulus"):
        device(keys.public.n)
    with pytest.raises(ValueError):
        sc.modexp_timing_device(keys.private, noise=-1)
    with pytest.raises(ValueError):
        sc.kocher_timing_attack(keys.public, device, messages=0)
    server = sc.crt_timing_server(keys.private)
    with pytest.raises(ValueError, match="smaller than the modulus"):
        server(keys.public.n)
    with pytest.raises(ValueError):
        sc.brumley_boneh_attack(keys.public, server, neighborhood=0)
    with pytest.raises(ValueError):
        sc.brumley_boneh_attack(keys.public, server, samples=0)


def test_brumley_boneh_factors_the_modulus():
    keys = csk.protocols.rsa_keygen(128, seed=0)
    server = sc.crt_timing_server(keys.private, seed=1)
    result = sc.brumley_boneh_attack(keys.public, server)
    assert result.success and result.factor in (keys.private.p, keys.private.q)
    assert keys.public.n % result.factor == 0
    assert result.queries > 0 and result.margins


def test_brumley_boneh_fails_without_a_timing_signal():
    keys = csk.protocols.rsa_keygen(64, seed=0)
    result = sc.brumley_boneh_attack(keys.public, lambda u: 1.0, neighborhood=2)
    assert not result.success and result.factor == 1
