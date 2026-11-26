"""Heartbleed (CVE-2014-0160): a heartbeat echo trusts the claimed length."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software


def test_an_honest_heartbeat_echoes_the_payload():
    result = software.heartbleed(b"ping", 4)
    assert (result.response, result.leaked) == (b"ping", b"")


def test_an_overlong_claim_leaks_the_secret_after_the_record():
    secret = software.heartbleed_secret(seed=7)
    result = software.heartbleed(b"hi", software.HEARTBLEED_MAX, seed=7)
    assert len(result.response) == software.HEARTBLEED_MAX
    assert result.leaked.endswith(secret) and secret.startswith(b"key=")


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=16), st.integers(0, 48), st.integers(0, 2**16))
def test_the_response_has_the_claimed_length_and_starts_with_the_payload(payload, claim, seed):
    result = software.heartbleed(payload, claim, seed=seed)
    assert len(result.response) == claim
    assert result.response[: len(payload)] == payload[:claim]
    patched = software.heartbleed(payload, claim, patched=True, seed=seed)
    assert patched.leaked == b""
    assert patched.response == (payload[:claim] if claim <= len(payload) else b"")


def test_the_secret_depends_on_the_seed():
    assert software.heartbleed_secret(1) != software.heartbleed_secret(2)
    assert len(software.heartbleed_secret()) == 32


def test_heartbleed_inputs_are_validated():
    with pytest.raises(ValueError, match="payload must be at most 16 bytes"):
        software.heartbleed(b"x" * 17, 17)
    with pytest.raises(ValueError, match="claimed_length must be at most 48"):
        software.heartbleed(b"x", 49)
    with pytest.raises(TypeError, match="payload must be bytes"):
        software.heartbleed("x", 1)
    with pytest.raises(TypeError, match="patched must be a bool"):
        software.heartbleed_target(patched=None)
