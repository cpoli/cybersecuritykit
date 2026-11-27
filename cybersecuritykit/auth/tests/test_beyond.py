"""Honeywords, iris-code biometrics, toy RSA and WebAuthn origin binding."""

import hashlib
import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk
from cybersecuritykit.auth.utils import rsa

auth = csk.auth


# --- honeywords -----------------------------------------------------------


def test_sweetwords_hide_the_password_among_tail_tweaks():
    s = auth.honeywords("Kabo42!x", 20, seed=1)
    assert len(s.sweetwords) == 20 and len(set(s.sweetwords)) == 20
    assert s.sweetwords[s.index] == "Kabo42!x"
    for word in s.sweetwords:
        # Tweaking the tail keeps the head and the character classes.
        assert word[:5] == "Kabo4"
        assert word[5].isdigit() and not word[6].isalnum() and word[7].islower()


def test_the_honeychecker_tells_password_honeyword_and_other_apart():
    s = auth.honeywords("raka7", 10, seed=2)
    decoy = s.sweetwords[(s.index + 1) % 10]
    assert auth.honeychecker_login(s, "raka7") == "accept"
    assert auth.honeychecker_login(s, decoy) == "alarm"
    assert auth.honeychecker_login(s, "not-there") == "reject"


def test_honeywords_reject_impossible_requests():
    with pytest.raises(ValueError):
        auth.honeywords("a", 30, seed=1)  # only 26 one-letter tweaks exist
    with pytest.raises(ValueError):
        auth.honeywords("", 5)
    with pytest.raises(ValueError):
        auth.honeywords("abc", 1)
    with pytest.raises(TypeError):
        auth.honeychecker_login(auth.honeywords("abc", 2), b"abc")


def test_a_thief_guessing_among_sweetwords_mostly_raises_alarms():
    passwords = auth.synthetic_corpus(400, seed=3)
    result = auth.honeyword_attack(passwords, k=20, seed=4)
    assert result.accounts == 400 and result.k == 20
    assert result.successes + result.alarms == 400
    # A uniform pick succeeds with probability 1/k: 20 expected, far below 400.
    assert 5 <= result.successes <= 40
    assert result.detection_rate > 0.9
    with pytest.raises(ValueError):
        auth.honeyword_attack([], k=5)


# --- iris biometrics ------------------------------------------------------


def test_daugman_false_match_is_an_exact_binomial_tail():
    assert abs(auth.daugman_false_match(0.0, 249) - 2.0**-249) < 1e-90
    # For an odd number of bits the tail up to just below half is exactly 1/2.
    assert abs(auth.daugman_false_match(0.5, 249) - 0.5) < 1e-10
    assert auth.daugman_false_match(1.0, 249) == 1.0
    expected = sum(math.comb(10, i) for i in range(4)) / 2**10
    assert abs(auth.daugman_false_match(0.3, 10) - expected) < 1e-10
    with pytest.raises(ValueError):
        auth.daugman_false_match(1.5)


def test_impostor_scores_follow_the_binomial_model():
    scores = auth.iris_scores(10, 4000, seed=5)
    rates = auth.far_frr(scores, [0.45])
    assert abs(rates.far[0] - auth.daugman_false_match(0.45)) < 0.02


def test_far_rises_and_frr_falls_with_the_threshold():
    scores = auth.iris_scores(300, 300, noise=0.3, seed=6)
    thresholds = [i / 20 for i in range(21)]
    rates = auth.far_frr(scores, thresholds)
    assert list(rates.far) == sorted(rates.far)
    assert list(rates.frr) == sorted(rates.frr, reverse=True)
    assert rates.far[-1] == 1.0 and rates.frr[-1] == 0.0
    with pytest.raises(ValueError):
        auth.far_frr(scores, [])
    with pytest.raises(ValueError):
        auth.far_frr(scores, [1.2])


def test_equal_error_rate_is_zero_when_the_distributions_separate():
    separated = auth.equal_error_rate(auth.iris_scores(200, 200, noise=0.1, seed=7))
    assert separated.far == separated.frr == 0.0
    overlapping = auth.equal_error_rate(auth.iris_scores(200, 200, noise=0.45, seed=7))
    assert overlapping.far > 0.05 and overlapping.frr > 0.05
    assert abs(overlapping.far - overlapping.frr) < 0.05


def test_iris_scores_validate_arguments():
    with pytest.raises(ValueError):
        auth.iris_scores(0, 5)
    with pytest.raises(ValueError):
        auth.iris_scores(5, 5, noise=0.6)
    with pytest.raises(ValueError):
        auth.iris_scores(5, 5, dof=0)


# --- toy RSA --------------------------------------------------------------


def test_miller_rabin_agrees_with_trial_division():
    def trial(n):
        return n >= 2 and all(n % d for d in range(2, math.isqrt(n) + 1))

    assert [n for n in range(3000) if rsa.is_probable_prime(n)] == [
        n for n in range(3000) if trial(n)
    ]
    assert not rsa.is_probable_prime(561)  # a Carmichael number


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=40))
def test_full_domain_hash_signatures_verify_and_tamper_fails(message):
    key = rsa.rsa_keypair(seed=8)
    signature = rsa.rsa_sign(key, message)
    assert rsa.rsa_verify(key.n, key.e, message, signature)
    assert not rsa.rsa_verify(key.n, key.e, message + b"!", signature)


def test_rsa_keypair_is_a_valid_key():
    key = rsa.rsa_keypair(bits=64, seed=9)
    assert key.n.bit_length() == 64
    assert all(pow(pow(m, key.e, key.n), key.d, key.n) == m for m in (2, 3, 12345))
    assert not rsa.rsa_verify(key.n, key.e, b"x", key.n)
    with pytest.raises(ValueError):
        rsa.rsa_keypair(bits=16)


# --- WebAuthn -------------------------------------------------------------

ORIGIN = "https://example.test"


def test_a_registered_authenticator_signs_for_its_own_origin():
    a = auth.webauthn_register("example.test", seed=10)
    assertion = auth.webauthn_get(a, ORIGIN, b"challenge")
    assert assertion is not None
    assert assertion.rp_id_hash == hashlib.sha256(b"example.test").digest()
    assert auth.webauthn_verify(a.credential, assertion, b"challenge", ORIGIN)
    assert not auth.webauthn_verify(a.credential, assertion, b"other", ORIGIN)
    assert not auth.webauthn_verify(a.credential, assertion, b"challenge", "https://x.test")
    # A subdomain may use its parent's credential.
    sub = auth.webauthn_get(a, "https://login.example.test/path", b"c", rp_id="example.test")
    assert sub is not None
    assert auth.webauthn_verify(a.credential, sub, b"c", "https://login.example.test/path")


def test_a_forged_signature_fails_verification():
    a = auth.webauthn_register("example.test", seed=11)
    assertion = auth.webauthn_get(a, ORIGIN, b"c")
    assert assertion is not None
    forged = type(assertion)(
        assertion.origin, assertion.challenge, assertion.rp_id_hash, assertion.signature + 1
    )
    assert not auth.webauthn_verify(a.credential, forged, b"c", ORIGIN)
    # The same key registered for another relying party does not match its RP ID hash.
    other = type(a.credential)("other.test", a.credential.credential_id, a.credential.n, 65537)
    assert not auth.webauthn_verify(other, assertion, b"c", ORIGIN)


def test_a_lookalike_origin_gets_no_assertion():
    a = auth.webauthn_register("example.test", seed=12)
    assert auth.webauthn_get(a, "https://login-example.test", b"c") is None
    # The phishing page cannot claim the real relying party either.
    assert auth.webauthn_get(a, "https://login-example.test", b"c", rp_id="example.test") is None
    with pytest.raises(ValueError):
        auth.webauthn_get(a, "http://example.test", b"c")
    with pytest.raises(ValueError):
        auth.webauthn_register("")


def test_phishing_relays_totp_codes_but_not_webauthn_assertions():
    outcome = auth.phishing_campaign(200, click_rate=0.3, seed=13)
    assert outcome.users == 200 and 30 < outcome.fooled < 90
    assert outcome.totp_takeovers == outcome.fooled
    assert outcome.webauthn_takeovers == 0
    assert auth.phishing_campaign(10, click_rate=0.0).fooled == 0
    with pytest.raises(ValueError):
        auth.phishing_campaign(0)
