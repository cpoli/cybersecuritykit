"""Tests for simple, differential and correlation power analysis."""

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel
KEY = bytes(range(16))


@pytest.fixture(scope="module")
def traces():
    return sc.aes_power_traces(KEY, 600, seed=1)


def test_traces_have_documented_layout(traces):
    assert traces.count == 600 and traces.samples == sc.LEAK_SAMPLES + 8
    assert traces.head(10).count == 10 and traces.head(10).plaintexts == traces.plaintexts[:10]


def test_noiseless_traces_are_hamming_weights():
    t = sc.aes_power_traces(KEY, 1, noise=0, extra_samples=0, fixed=bytes(16))
    sbox = csk.symmetric.AES_SBOX
    assert t.traces[0][:16] == tuple(float(bin(k).count("1")) for k in KEY)
    assert t.traces[0][16:32] == tuple(float(bin(sbox[k]).count("1")) for k in KEY)
    assert set(t.plaintexts) == {bytes(16)}


def test_dpa_recovers_every_byte(traces):
    for byte in range(16):
        guess = sc.dpa_attack(traces, byte)
        assert guess.key_byte == KEY[byte] and guess.rank(KEY[byte]) == 0
        assert guess.traces == 600 and len(guess.scores) == 256


def test_dpa_on_another_selection_bit(traces):
    assert sc.dpa_attack(traces, 15, bit=3).key_byte == KEY[15]


def test_dpa_scores_zero_when_a_partition_is_empty():
    one = sc.aes_power_traces(KEY, 3, fixed=bytes(16), seed=0)
    assert sc.dpa_attack(one, 0).scores == (0.0,) * 256


def test_cpa_needs_fewer_traces(traces):
    guess = sc.cpa_attack(traces.head(60), 4)
    assert guess.key_byte == KEY[4]
    assert all(-1 <= s <= 1 for s in guess.scores)


def test_cpa_on_constant_traces_scores_zero():
    flat = sc.aes_power_traces(KEY, 4, noise=0, fixed=bytes(16))
    assert sc.cpa_attack(flat, 0).scores == (0.0,) * 256


def test_first_order_attacks_fail_on_masked_traces():
    masked = sc.aes_power_traces(KEY, 2000, noise=0.3, masked=True, seed=4)
    assert sc.cpa_attack(masked, 2).key_byte != KEY[2]


def test_spa_reads_the_exponent_from_one_trace():
    keys = csk.protocols.rsa_keygen(64, seed=2)
    trace = sc.modexp_power_trace(keys.private, 42, seed=3)
    result = sc.spa_attack(keys.public, trace)
    assert result.success and result.exponent == keys.private.d
    assert result.queries == 1 and set(result.operations) == {"S", "M"}
    assert len(result.margins) == len(result.operations)
    assert result.operations.count("S") == keys.private.d.bit_length() - 1


def test_spa_burst_levels():
    key = csk.protocols.rsa_key(61, 53, e=17)
    trace = sc.modexp_power_trace(key.private, 5, noise=0)
    assert max(trace) == sc.MULTIPLY_LEVEL and sc.SQUARE_LEVEL in trace and 0.0 in trace


def test_spa_on_a_flat_trace_fails():
    key = csk.protocols.rsa_key(61, 53, e=17)
    result = sc.spa_attack(key.public, (1.0, 1.0, 0.0, 1.0))
    assert not result.success and result.operations == "SS"


def test_power_inputs_are_validated(traces):
    with pytest.raises(ValueError, match="16 bytes"):
        sc.aes_power_traces(b"short", 1)
    with pytest.raises(ValueError, match="16-byte plaintext"):
        sc.aes_power_traces(KEY, 1, fixed=b"x")
    with pytest.raises(ValueError):
        sc.aes_power_traces(KEY, 0)
    with pytest.raises(ValueError, match="0 to 15"):
        sc.dpa_attack(traces, 16)
    with pytest.raises(ValueError, match="0 to 7"):
        sc.dpa_attack(traces, 0, bit=8)
    key = csk.protocols.rsa_key(61, 53, e=17)
    with pytest.raises(ValueError, match="smaller than the modulus"):
        sc.modexp_power_trace(key.private, key.public.n)
    with pytest.raises(ValueError, match="empty"):
        sc.spa_attack(key.public, ())
