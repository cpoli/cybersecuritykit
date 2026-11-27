"""Tests for cybersecuritykit.detection.systems.polygraph."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

detection = csk.detection

BENIGN = (
    b"GET /index.html HTTP/1.1\r\nHost: www.example.test\r\n\r\n",
    b"GET /toy.cgi?q=weather HTTP/1.1\r\nHost: www.example.test\r\n\r\n",
)


def test_polymorphic_worm_is_seeded_and_keeps_its_invariants():
    worms = detection.polymorphic_worm(6, seed=3)
    assert worms == detection.polymorphic_worm(6, seed=3)
    assert len(set(worms)) == 6
    for worm in worms:
        assert worm.startswith(b"GET /toy.cgi?q=")
        assert worm.index(b"\xde\xad\xbe\xef") < worm.index(b"\x13\x37\x13\x37")
        assert worm.endswith(b"Host: www.example.test\r\n\r\n")


def test_extract_tokens_keeps_maximal_common_substrings():
    assert detection.extract_tokens([b"xxABCDyyEFG", b"EFGzzABCDw"]) == (b"ABCD", b"EFG")
    assert detection.extract_tokens([b"abc"]) == (b"abc",)
    assert detection.extract_tokens([b"abc", b"xyz"]) == ()
    assert detection.extract_tokens([b"ab", b"ab"], min_length=3) == ()


@given(st.lists(st.binary(min_size=0, max_size=12), min_size=1, max_size=4))
def test_every_extracted_token_is_in_every_sample(samples):
    tokens = detection.extract_tokens(samples, min_length=2)
    assert all(len(t) >= 2 and all(t in s for s in samples) for t in tokens)
    assert not any(t != u and t in u for t in tokens for u in tokens)


def test_signature_kinds_on_the_toy_worm():
    worms = detection.polymorphic_worm(8, seed=1)
    fresh = detection.polymorphic_worm(20, seed=2)
    for kind in detection.SIGNATURE_KINDS:
        signature = detection.polygraph_signature(worms, BENIGN, kind=kind)
        assert signature.false_negatives == 0.0
        assert all(detection.signature_matches(kind, signature.tokens, w) for w in fresh)
    # The longest token is the second invariant fused to the fixed HTTP trailer.
    longest = detection.polygraph_signature(worms, BENIGN, kind="longest")
    assert longest.tokens == (b"\x13\x37\x13\x37 HTTP/1.1\r\nHost: www.example.test\r\n\r\n",)
    conjunction = detection.polygraph_signature(worms, BENIGN)
    assert b"\xde\xad\xbe\xef" in conjunction.tokens
    assert conjunction.false_positives == 0.0


def test_subsequence_respects_token_order():
    tokens = (b"AB", b"CD")
    assert detection.signature_matches("subsequence", tokens, b"..AB..CD")
    assert not detection.signature_matches("subsequence", tokens, b"CD..AB")
    assert detection.signature_matches("conjunction", tokens, b"CD..AB")
    assert detection.signature_matches("longest", (b"A", b"CDE"), b"xCDEx")
    assert not detection.signature_matches("subsequence", (b"AB",), b"")


def test_polygraph_rejects_bad_input():
    worms = detection.polymorphic_worm(3, seed=1)
    with pytest.raises(ValueError):
        detection.polymorphic_worm(0)
    with pytest.raises(ValueError, match="empty"):
        detection.extract_tokens([])
    with pytest.raises(TypeError):
        detection.extract_tokens(["text"])
    with pytest.raises(ValueError):
        detection.extract_tokens([b"abc"], min_length=0)
    with pytest.raises(ValueError, match="kind"):
        detection.signature_matches("regex", (b"a",), b"a")
    with pytest.raises(ValueError, match="tokens"):
        detection.signature_matches("conjunction", (), b"a")
    with pytest.raises(TypeError):
        detection.signature_matches("conjunction", (b"a",), "a")
    with pytest.raises(ValueError, match="kind"):
        detection.polygraph_signature(worms, BENIGN, kind="regex")
    with pytest.raises(ValueError, match="benign"):
        detection.polygraph_signature(worms, [])
    with pytest.raises(ValueError, match="shares no token"):
        detection.polygraph_signature([b"abc", b"xyz"], BENIGN)
