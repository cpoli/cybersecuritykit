"""Klein's mangling rules, Oechslin's rainbow tables and Weir's PCFG guesser."""

import hashlib
import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

auth = csk.auth


def test_mangle_applies_each_rule_to_each_word_without_duplicates():
    guesses = auth.mangle(["kabo", "Tusi"], ["identity", "capitalize", "reverse"])
    assert guesses == ("kabo", "Tusi", "Kabo", "obak", "isuT")
    assert auth.mangle(["kabo"], ["append_digit"])[:3] == ("kabo0", "kabo1", "kabo2")
    assert auth.mangle(["kabo"], ["leet"]) == ("k4b0",)
    assert set(auth.mangle(["ab"], auth.RULES)) >= {"ab", "AB", "abab", "ba", "Ab"}


def test_rules_crack_what_the_bare_dictionary_misses():
    file = auth.password_file({"a": "kabo", "b": "Kabo", "c": "kabo7", "d": "zzz"}, salt_bits=12)
    bare = auth.dictionary_attack(file, ["kabo"], ["identity"])
    ruled = auth.dictionary_attack(file, ["kabo"], ["identity", "capitalize", "append_digit"])
    assert bare.fraction == 0.25
    assert ruled.fraction == 0.75 and ruled.guess_numbers["c"] == 10


def test_mangle_rejects_unknown_rules_and_non_strings():
    with pytest.raises(ValueError):
        auth.mangle(["kabo"], ["shout"])
    with pytest.raises(TypeError):
        auth.mangle([b"kabo"], ["identity"])


def _passwords(n, length, alphabet="abc"):
    return [
        "".join(alphabet[(i // len(alphabet) ** j) % len(alphabet)] for j in range(length))
        for i in range(n)
    ]


def test_rainbow_lookup_inverts_every_password_on_a_chain():
    table = auth.rainbow_table(3, chains=40, chain_length=8, alphabet="abcd", seed=1)
    assert table.space == 64 and table.chains == 40
    found = 0
    for password in _passwords(64, 3, "abcd"):
        lookup = auth.rainbow_lookup(table, hashlib.sha256(password.encode()).digest())
        assert lookup.password in (None, password)
        found += lookup.password is not None
        assert lookup.hashes >= 1
    assert abs(found / 64 - auth.rainbow_coverage(table)) < 1e-10


def test_longer_chains_trade_lookup_hashes_for_memory():
    short = auth.rainbow_table(4, chains=200, chain_length=4, alphabet="abcd", seed=2)
    long = auth.rainbow_table(4, chains=50, chain_length=16, alphabet="abcd", seed=2)
    assert len(long.endpoints) < len(short.endpoints)
    digest = hashlib.sha256(b"zzzz").digest()  # outside the alphabet: never found
    miss_short, miss_long = auth.rainbow_lookup(short, digest), auth.rainbow_lookup(long, digest)
    assert miss_short.password is None and miss_long.password is None
    # A miss walks every column: t(t-1)/2 hashes for chains of length t, plus false alarms.
    assert miss_short.hashes >= 4 * 3 // 2 and miss_long.hashes >= 16 * 15 // 2
    assert miss_long.hashes > miss_short.hashes


def test_rainbow_rejects_bad_arguments():
    with pytest.raises(ValueError):
        auth.rainbow_table(0, chains=1, chain_length=1)
    with pytest.raises(ValueError):
        auth.rainbow_table(2, chains=1, chain_length=1, alphabet="aa")
    with pytest.raises(ValueError):
        auth.rainbow_table(2, chains=0, chain_length=1)
    table = auth.rainbow_table(2, chains=1, chain_length=1)
    with pytest.raises(ValueError):
        auth.rainbow_lookup(table, b"short")


CORPUS = ["kabo12", "kabo12", "tusi12", "kabo!", "tusi99", "Mela"]


def test_pcfg_learns_structures_and_terminals_from_the_corpus():
    model = auth.train_pcfg(CORPUS)
    structures = dict(model.structures)
    assert abs(structures[("L4", "D2")] - 4 / 6) < 1e-10
    assert abs(structures[("L4", "S1")] - 1 / 6) < 1e-10
    assert model.structures[0][0] == ("L4", "D2")
    assert dict(model.terminals["D2"]) == {"12": 0.75, "99": 0.25}
    assert abs(sum(p for _, p in model.terminals["L4"]) - 1) < 1e-10


def test_pcfg_guesses_in_non_increasing_probability_and_each_once():
    model = auth.train_pcfg(CORPUS)
    result = auth.pcfg_guesses(model)
    assert result.guesses[0] == "kabo12"
    assert all(
        a >= b - 1e-12
        for a, b in zip(result.probabilities[:-1], result.probabilities[1:], strict=True)
    )
    assert len(set(result.guesses)) == len(result.guesses)
    # Every structure with every choice of its terminals: 3*2 + 3*1 + 3 guesses.
    total = sum(
        math.prod(len(model.terminals[s]) for s in structure) for structure, _ in model.structures
    )
    assert len(result.guesses) == total
    assert abs(sum(result.probabilities) - 1) < 1e-10
    assert auth.pcfg_guesses(model, limit=2).guesses == result.guesses[:2]


@settings(max_examples=25, deadline=None)
@given(st.integers(0, 10**6))
def test_pcfg_guesses_are_sorted_on_synthetic_corpora(seed):
    model = auth.train_pcfg(auth.synthetic_corpus(60, vocabulary_size=30, seed=seed))
    probabilities = auth.pcfg_guesses(model, limit=200).probabilities
    assert all(a >= b - 1e-12 for a, b in zip(probabilities[:-1], probabilities[1:], strict=True))


def test_pcfg_rejects_bad_arguments():
    with pytest.raises(TypeError):
        auth.segment(b"Kabo12")
    with pytest.raises(ValueError):
        auth.train_pcfg([])
    with pytest.raises(ValueError):
        auth.train_pcfg([""])
    with pytest.raises(ValueError):
        auth.pcfg_guesses(auth.train_pcfg(CORPUS), limit=0)
