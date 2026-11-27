"""Tests for Van Eck screen reconstruction, keystroke timing and acoustic cryptanalysis."""

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel
BAR = [[float(c < 5) for c in range(20)] for _ in range(12)]


def test_van_eck_finds_the_line_period_and_rebuilds_the_image():
    signal = sc.raster_emanation(BAR, frames=8, blanking=8, seed=1)
    result = sc.van_eck_reconstruct(signal, rows=12)
    assert result.line_period == 28 and len(result.image) == 12
    assert all(len(row) == 28 for row in result.image)
    bright = [sum(row[c] for row in result.image) / 12 for c in range(28)]
    assert min(bright[:5]) > max(bright[5:20])


def test_raster_without_noise_repeats_exactly():
    signal = sc.raster_emanation(BAR, frames=2, blanking=0, noise=0)
    assert len(signal) == 2 * 12 * 20 and signal[: 12 * 20] == signal[12 * 20 :]


def test_emanation_inputs_are_validated():
    with pytest.raises(ValueError, match="at least one row"):
        sc.raster_emanation([])
    with pytest.raises(ValueError, match="same length"):
        sc.raster_emanation([[1.0, 0.0], [1.0]])
    signal = sc.raster_emanation(BAR, frames=1, seed=0)
    with pytest.raises(ValueError, match="max_lag"):
        sc.van_eck_reconstruct(signal, rows=12, max_lag=len(signal))
    with pytest.raises(ValueError, match="constant"):
        sc.van_eck_reconstruct([0.0] * 300, rows=2)
    with pytest.raises(ValueError, match="shorter than one frame"):
        sc.van_eck_reconstruct(signal, rows=200)


def test_keystroke_timing_ranks_the_typed_password_first():
    words = ["dragon", "monkey", "shadow", "master", "qwerty", "letmein", "abc"]
    hits = sum(
        sc.keystroke_attack(sc.keystroke_latencies(w, seed=s), words).rank(w) == 0
        for w in words[:5]
        for s in range(10)
    )
    assert hits > 25  # far above the one-in-five of guessing
    result = sc.keystroke_attack(sc.keystroke_latencies("dragon", seed=3), words + ["dragon"])
    assert result.candidates.count("dragon") == 1 and "abc" not in result.candidates
    assert list(result.log_likelihoods) == sorted(result.log_likelihoods, reverse=True)


def test_keystroke_classes_order_the_mean_latencies():
    means = {k: m for k, (m, _) in sc.KEY_PAIR_LATENCIES.items()}
    assert means["alternate hands"] < means["same hand"] < means["same finger"]
    gaps = sc.keystroke_latencies("aaqp", seed=1)  # repeat, same finger, alternate hands
    assert len(gaps) == 3 and all(g >= 1 for g in gaps)


def test_keystroke_inputs_are_validated():
    with pytest.raises(TypeError):
        sc.keystroke_latencies(b"ab")
    with pytest.raises(ValueError, match="lowercase"):
        sc.keystroke_latencies("A1")
    with pytest.raises(ValueError, match="lowercase"):
        sc.keystroke_latencies("a")
    with pytest.raises(ValueError, match="non-empty tuple"):
        sc.keystroke_attack([100.0], ["ab"])
    with pytest.raises(ValueError, match="non-empty tuple"):
        sc.keystroke_attack((), ["ab"])
    with pytest.raises(ValueError):
        sc.keystroke_attack((-1.0,), ["ab"])
    with pytest.raises(ValueError, match="no dictionary word"):
        sc.keystroke_attack((100.0,), ["abc"])


@pytest.mark.parametrize("seed", range(3))
def test_acoustic_attack_factors_the_modulus(seed):
    keys = csk.protocols.rsa_keygen(64, seed=seed)
    device = sc.acoustic_decryption_device(keys.private, seed=seed + 1)
    result = sc.acoustic_attack(keys.public, device)
    assert result.success and result.factor == keys.private.q
    bits = keys.private.q.bit_length()
    assert len(result.margins) == bits - 2 and result.queries == 16 * bits


def test_acoustic_tone_follows_the_residue_weight():
    key = csk.protocols.rsa_key(61, 53, e=17)
    device = sc.acoustic_decryption_device(key.private, noise=0)
    assert device(52) < device(53) == device(0) == 35.0


def test_acoustic_attack_reports_failure():
    key = csk.protocols.rsa_key(61, 53, e=17)
    flat = sc.acoustic_attack(key.public, lambda c: 0.0, bits=2, repeats=1)
    assert flat.factor == 1 and not flat.success and flat.margins == ()
    wrong = sc.acoustic_attack(key.public, sc.acoustic_decryption_device(key.private), bits=5)
    assert not wrong.success


def test_acoustic_inputs_are_validated():
    key = csk.protocols.rsa_key(61, 53, e=17)
    device = sc.acoustic_decryption_device(key.private)
    with pytest.raises(ValueError, match="less than n"):
        device(key.public.n)
    with pytest.raises(TypeError):
        sc.acoustic_decryption_device(key.public)
    with pytest.raises(TypeError):
        sc.acoustic_attack(key.private, device)
    with pytest.raises(ValueError):
        sc.acoustic_attack(key.public, device, bits=1)
    with pytest.raises(ValueError):
        sc.acoustic_attack(key.public, device, repeats=0)
