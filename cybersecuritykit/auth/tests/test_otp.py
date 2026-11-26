"""HOTP (RFC 4226) and TOTP (RFC 6238) against their published test vectors."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

auth = csk.auth

RFC4226_KEY = b"12345678901234567890"
RFC4226_CODES = [
    "755224",
    "287082",
    "359152",
    "969429",
    "338314",
    "254676",
    "287922",
    "162583",
    "399871",
    "520489",
]

RFC6238_KEYS = {
    "sha1": b"12345678901234567890",
    "sha256": b"12345678901234567890123456789012",
    "sha512": b"1234567890" * 6 + b"1234",
}
RFC6238_CODES = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


@pytest.mark.parametrize("counter", range(10))
def test_hotp_matches_rfc_4226_appendix_d(counter):
    assert auth.hotp(RFC4226_KEY, counter) == RFC4226_CODES[counter]


@pytest.mark.parametrize("row", RFC6238_CODES)
@pytest.mark.parametrize("column, algorithm", [(1, "sha1"), (2, "sha256"), (3, "sha512")])
def test_totp_matches_rfc_6238_appendix_b(row, column, algorithm):
    code = auth.totp(RFC6238_KEYS[algorithm], row[0], digits=8, algorithm=algorithm)
    assert code == row[column]


def test_hotp_verify_finds_a_code_ahead_within_the_look_ahead_window():
    assert auth.hotp_verify(RFC4226_KEY, "969429", 0, look_ahead=5) == 4
    assert auth.hotp_verify(RFC4226_KEY, "969429", 0, look_ahead=2) is None
    assert auth.hotp_verify(RFC4226_KEY, "755224", 1) is None


def test_totp_verify_reports_the_step_offset_of_a_skewed_token():
    key = RFC6238_KEYS["sha1"]
    assert auth.totp_verify(key, "07081804", 1111111109, digits=8) == 0
    # The token's clock is one step (30 s) behind the server's.
    assert auth.totp_verify(key, "07081804", 1111111109 + 30, digits=8) == -1
    assert auth.totp_verify(key, "07081804", 1111111109 + 90, digits=8) is None
    assert auth.totp_verify(key, "07081804", 1111111109 + 90, digits=8, window=3) == -3


def test_short_codes_are_accepted_by_verify_only_at_the_right_length():
    assert auth.hotp_verify(RFC4226_KEY, "55224", 0) is None


def test_totp_steps_before_t0_are_rejected():
    with pytest.raises(ValueError, match="t0"):
        auth.totp(RFC4226_KEY, 10, t0=20)


def test_guess_probability_follows_rfc_4226_section_7():
    assert auth.hotp_guess_probability(1, look_ahead=0) == 1e-6
    assert abs(auth.hotp_guess_probability(100, look_ahead=9) - 1e-3) < 1e-12
    assert auth.hotp_guess_probability(10**6, look_ahead=10) == 1.0


def test_clock_drift_without_resync_eventually_locks_the_user_out():
    drift = auth.totp_drift(RFC4226_KEY, drift=5.0, days=30)
    assert drift.days == tuple(range(30))
    assert drift.accepted[0]
    assert not drift.accepted[-1]
    assert drift.skew[-1] >= 4


def test_clock_drift_with_resync_follows_the_token():
    drift = auth.totp_drift(RFC4226_KEY, drift=5.0, days=30, resync=True)
    assert all(drift.accepted)
    assert drift.resync


def test_a_negative_drift_is_symmetric():
    drift = auth.totp_drift(RFC4226_KEY, drift=-5.0, days=30)
    assert drift.skew[-1] <= -4
    assert not drift.accepted[-1]


@pytest.mark.parametrize(
    "kwargs, error",
    [
        ({"key": b""}, ValueError),
        ({"key": "secret"}, TypeError),
        ({"counter": -1}, ValueError),
        ({"digits": 5}, ValueError),
        ({"digits": 11}, ValueError),
        ({"algorithm": "md5"}, ValueError),
    ],
)
def test_hotp_rejects_bad_arguments(kwargs, error):
    arguments = {"key": RFC4226_KEY, "counter": 0, **kwargs}
    with pytest.raises(error):
        auth.hotp(**arguments)


def test_verify_rejects_a_non_string_code_and_bad_windows():
    with pytest.raises(TypeError):
        auth.hotp_verify(RFC4226_KEY, 755224, 0)
    with pytest.raises(ValueError):
        auth.hotp_verify(RFC4226_KEY, "755224", 0, look_ahead=-1)
    with pytest.raises(ValueError):
        auth.totp_verify(RFC4226_KEY, "755224", 0, window=-1)
    with pytest.raises(TypeError):
        auth.totp_verify(RFC4226_KEY, 755224, 0)
    with pytest.raises(TypeError):
        auth.totp(RFC4226_KEY, "59")
    with pytest.raises(ValueError):
        auth.totp(RFC4226_KEY, 59, step=0)
    with pytest.raises(ValueError):
        auth.hotp_guess_probability(0)
    with pytest.raises(ValueError):
        auth.totp_drift(RFC4226_KEY, drift=1.0, days=0)
    with pytest.raises(TypeError):
        auth.totp_drift(RFC4226_KEY, drift="1", days=1)


@settings(max_examples=25, deadline=None)
@given(st.binary(min_size=1, max_size=40), st.integers(0, 2**40), st.integers(6, 10))
def test_every_code_verifies_at_its_own_counter(key, counter, digits):
    code = auth.hotp(key, counter, digits=digits)
    assert len(code) == digits and code.isdigit()
    assert auth.hotp_verify(key, code, counter, look_ahead=0, digits=digits) == counter + 1
