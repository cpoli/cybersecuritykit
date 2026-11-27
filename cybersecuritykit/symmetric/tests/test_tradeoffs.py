"""Hellman's time-memory trade-off and meet-in-the-middle, through the public API."""

import pytest

import cybersecuritykit as csk

sym = csk.symmetric


def spn_encrypt_under(key, plaintext):
    return sym.spn_encrypt(plaintext, sym.spn_key_schedule(key))


def test_hellman_tables_find_covered_keys():
    tables = sym.hellman_tables(key_bits=10, chains=16, chain_length=16, tables=8, seed=1)
    assert tables.key_bits == 10 and len(tables.tables) == 8
    assert all(len(t) <= 16 for t in tables.tables)
    assert 0.3 < tables.coverage <= 1
    found = 0
    for key in range(0, 1024, 37):
        result = sym.hellman_attack(tables, spn_encrypt_under(key, tables.plaintext))
        if result.key is not None:
            found += 1
            assert spn_encrypt_under(result.key, tables.plaintext) == spn_encrypt_under(
                key, tables.plaintext
            )
            assert result.encryptions >= 1
    assert found >= 10


def test_hellman_attack_reports_failure_and_false_alarms():
    tables = sym.hellman_tables(key_bits=8, chains=2, chain_length=4, tables=1, seed=3)
    results = [sym.hellman_attack(tables, c) for c in range(0, 1 << 16, 97)]
    assert any(r.key is None for r in results)
    assert sum(r.false_alarms for r in results) > 0


def test_hellman_rejects_bad_inputs():
    with pytest.raises(ValueError, match="key_bits"):
        sym.hellman_tables(key_bits=17)
    with pytest.raises(ValueError, match="chains"):
        sym.hellman_tables(chains=0)
    with pytest.raises(ValueError, match="ciphertext"):
        sym.hellman_attack(sym.hellman_tables(key_bits=4, chains=2, chain_length=2), 1 << 16)


def test_double_encryption_and_meet_in_the_middle():
    k1, k2 = 0x2A7, 0x13C
    assert sym.double_encrypt(0x1234, k1, k2) == spn_encrypt_under(
        k2, spn_encrypt_under(k1, 0x1234)
    )
    pairs = [(p, sym.double_encrypt(p, k1, k2)) for p in (0x0000, 0xBEEF, 0x1234)]
    result = sym.meet_in_the_middle(pairs, key_bits=10)
    assert (k1, k2) in result.keys
    assert result.encryptions == 2 * 1024
    assert result.candidates >= len(result.keys)
    one = sym.meet_in_the_middle(pairs[:1], key_bits=10)
    assert len(one.keys) > len(result.keys)


def test_meet_in_the_middle_rejects_bad_inputs():
    with pytest.raises(ValueError, match="at least one"):
        sym.meet_in_the_middle([], key_bits=4)
    with pytest.raises(ValueError, match="key_bits"):
        sym.meet_in_the_middle([(0, 0)], key_bits=0)
    with pytest.raises(ValueError, match="key"):
        sym.double_encrypt(0, 1 << 16, 0)
