"""Differential and linear cryptanalysis of the Heys SPN, through the public API."""

import pytest

import cybersecuritykit as csk

sym = csk.symmetric


def test_difference_distribution_table_matches_heys_table_7():
    ddt = sym.difference_distribution_table(sym.HEYS_SBOX)
    assert ddt[0][0] == 16
    assert all(sum(row) == 16 for row in ddt)
    # Heys, Table 7: the entries used by the characteristic.
    assert ddt[0xB][0x2] == 8
    assert ddt[0x4][0x6] == 6
    assert ddt[0x2][0x5] == 6


def test_linear_approximation_table_matches_heys_table_4():
    lat = sym.linear_approximation_table(sym.HEYS_SBOX)
    assert lat[0][0] == 8
    # Heys, Table 4, as counts minus 8.
    assert lat[0xB][0x4] == 4
    assert lat[0x4][0x5] == -4
    assert all(lat[a][0] == 0 for a in range(1, 16))


def test_tables_reject_bad_sboxes():
    with pytest.raises(ValueError, match="permutation"):
        sym.difference_distribution_table([0] * 16)
    with pytest.raises(ValueError, match="permutation"):
        sym.linear_approximation_table(list(range(15)))


def test_differential_attack_recovers_target_nibbles():
    keys = sym.spn_round_keys(4, seed=7)
    result = sym.differential_attack(keys, pairs=5000)
    assert result.partial_key == keys[-1] & 0x0F0F
    assert result.samples == 5000 and len(result.scores) == 256
    best = max(result.scores)
    assert best > 50  # about 27/1024 of 5000 right pairs
    assert sorted(result.scores)[-2] < best


def test_linear_attack_recovers_target_nibbles():
    keys = sym.spn_round_keys(4, seed=11)
    result = sym.linear_attack(keys, known_plaintexts=10000)
    assert result.partial_key == keys[-1] & 0x0F0F
    assert abs(max(result.scores) - 1 / 32) < 0.015


def test_attacks_reject_bad_inputs():
    keys = sym.spn_round_keys(4)
    with pytest.raises(ValueError, match="five"):
        sym.differential_attack(keys[:4])
    with pytest.raises(ValueError, match="pairs"):
        sym.differential_attack(keys, pairs=0)
    with pytest.raises(ValueError, match="five"):
        sym.linear_attack(keys + (0,))
    with pytest.raises(ValueError, match="known_plaintexts"):
        sym.linear_attack(keys, known_plaintexts=0)
