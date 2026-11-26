"""Synthetic password corpora: seeded vocabulary, user model and policies."""

from collections import Counter

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

auth = csk.auth


def test_vocabulary_is_seeded_distinct_and_lowercase():
    words = auth.synthetic_vocabulary(200, seed=3)
    assert len(set(words)) == 200
    assert all(w.isalpha() and w.islower() for w in words)
    assert words == auth.synthetic_vocabulary(200, seed=3)
    assert words != auth.synthetic_vocabulary(200, seed=4)


def test_corpus_is_reproducible_and_heavy_headed():
    corpus = auth.synthetic_corpus(2000, seed=1)
    assert corpus == auth.synthetic_corpus(2000, seed=1)
    counts = Counter(corpus).most_common()
    # A Zipf user model: the top password is far more common than the median one.
    assert counts[0][1] > 20 * counts[len(counts) // 2][1]


@settings(max_examples=25, deadline=None)
@given(st.sampled_from(auth.POLICIES), st.integers(0, 10**6))
def test_every_generated_password_complies_with_its_policy(policy, seed):
    corpus = auth.synthetic_corpus(50, policy=policy, vocabulary_size=100, seed=seed)
    assert all(auth.complies(p, policy) for p in corpus)


def test_policies_check_their_published_rules():
    assert auth.complies("abc", "none")
    assert not auth.complies("abcdefg", "basic8")
    assert auth.complies("abcdefgh", "basic8")
    assert not auth.complies("abcdefghijklmno", "basic16")
    assert auth.complies("abcdefghijklmnop", "basic16")
    assert auth.complies("Kabo12!x", "comprehensive8")
    assert not auth.complies("kabo12!x", "comprehensive8")  # no upper case
    assert not auth.complies("KABO12!X", "comprehensive8")  # no lower case
    assert not auth.complies("Kabozz!x", "comprehensive8")  # no digit
    assert not auth.complies("Kabo12zx", "comprehensive8")  # no symbol
    assert not auth.complies("Kab12!x", "comprehensive8")  # too short


def test_passphrase_policy_spreads_passwords_more_than_composition_rules():
    long = Counter(auth.synthetic_corpus(3000, policy="basic16", seed=2))
    composed = Counter(auth.synthetic_corpus(3000, policy="comprehensive8", seed=2))
    assert len(long) > len(composed)


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"n": 0}, ValueError),
        ({"policy": "strong"}, ValueError),
        ({"vocabulary_size": 0}, ValueError),
        ({"exponent": 0}, ValueError),
        ({"seed": 1.5}, TypeError),
    ],
)
def test_corpus_rejects_bad_arguments(kwargs, error):
    with pytest.raises(error):
        auth.synthetic_corpus(**{"n": 10, **kwargs})


def test_vocabulary_and_complies_reject_bad_arguments():
    with pytest.raises(ValueError):
        auth.synthetic_vocabulary(0)
    with pytest.raises(ValueError):
        auth.synthetic_vocabulary(10001)
    with pytest.raises(ValueError):
        auth.complies("abc", "strong")
    with pytest.raises(TypeError):
        auth.complies(b"abc", "none")
