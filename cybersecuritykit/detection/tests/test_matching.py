"""Tests for cybersecuritykit.detection.systems.matching."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

detection = csk.detection

small = st.binary(min_size=0, max_size=40).map(lambda b: bytes(x % 3 + 97 for x in b))
patterns = st.binary(min_size=1, max_size=4).map(lambda b: bytes(x % 3 + 97 for x in b))


def test_aho_corasick_matches_the_published_machine():
    # Aho and Corasick (1975), Fig. 1: keywords he, she, his, hers.
    machine = detection.aho_corasick([b"he", b"she", b"his", b"hers"])
    assert machine.states == 10
    assert machine.fail == (0, 0, 0, 0, 1, 2, 0, 3, 0, 3)
    assert machine.goto[0] == {ord("h"): 1, ord("s"): 3}
    assert machine.output[5] == (1, 0)


def test_aho_corasick_finds_the_ushers_matches():
    machine = detection.aho_corasick([b"he", b"she", b"his", b"hers"])
    result = detection.aho_corasick_search(machine, b"ushers")
    found = [(m.start, m.pattern) for m in result.matches]
    assert found == [(1, b"she"), (2, b"he"), (2, b"hers")]
    assert result.starts == (1, 2, 2)
    assert result.text_length == 6
    assert result.steps <= 2 * len(b"ushers")


@given(st.lists(patterns, min_size=1, max_size=4, unique=True), small)
def test_aho_corasick_agrees_with_naive_search(keys, text):
    machine = detection.aho_corasick(keys)
    result = detection.aho_corasick_search(machine, text)
    expected = sorted(
        (m.start, m.pattern) for key in keys for m in detection.naive_search(key, text).matches
    )
    assert sorted((m.start, m.pattern) for m in result.matches) == expected
    assert result.steps <= 2 * len(text)


@given(patterns, small)
def test_boyer_moore_agrees_with_naive_search(pattern, text):
    expected = detection.naive_search(pattern, text).starts
    assert detection.boyer_moore(pattern, text).starts == expected


def test_boyer_moore_skips_most_of_the_text():
    text = b"HERE IS A SIMPLE EXAMPLE"
    result = detection.boyer_moore(b"EXAMPLE", text)
    assert result.starts == (17,)
    assert result.steps < len(text)
    assert detection.naive_search(b"EXAMPLE", text).steps > result.steps


def test_naive_search_counts_comparisons():
    result = detection.naive_search(b"aa", b"aaaa")
    assert result.starts == (0, 1, 2)
    assert result.steps == 6
    assert detection.naive_search(b"abc", b"ab").matches == ()


def test_bad_character_table_keeps_the_last_occurrence():
    assert detection.bad_character_table(b"abca") == {ord("a"): 3, ord("b"): 1, ord("c"): 2}


def test_good_suffix_table_for_periodic_and_bordered_patterns():
    # Strong rule: after matching k a's and failing, every a must clear the
    # mismatched text byte, so the shift is k + 1; a full match shifts by the period.
    assert detection.good_suffix_table(b"aaaa") == (1, 1, 2, 3, 4)
    table = detection.good_suffix_table(b"abcab")
    assert len(table) == 6
    assert table[0] == 3  # the border "ab" lets a full match shift by 3


def test_matching_rejects_bad_input():
    with pytest.raises(ValueError):
        detection.naive_search(b"", b"abc")
    with pytest.raises(TypeError):
        detection.boyer_moore("abc", b"abc")
    with pytest.raises(TypeError):
        detection.naive_search(b"a", "abc")
    with pytest.raises(ValueError, match="empty"):
        detection.aho_corasick([])
    with pytest.raises(ValueError, match="distinct"):
        detection.aho_corasick([b"a", b"a"])
    with pytest.raises(ValueError):
        detection.aho_corasick([b""])
    with pytest.raises(TypeError, match="aho_corasick"):
        detection.aho_corasick_search([b"a"], b"a")
