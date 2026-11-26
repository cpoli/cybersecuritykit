"""HMAC-based and time-based one-time passwords (RFC 4226 and RFC 6238).

D. M'Raihi, M. Bellare, F. Hoornaert, D. Naccache and O. Ranen, "HOTP: An
HMAC-Based One-Time Password Algorithm", RFC 4226, December 2005; D. M'Raihi,
S. Machani, M. Pei and J. Rydell, "TOTP: Time-Based One-Time Password
Algorithm", RFC 6238, May 2011. A shared key and a moving factor go through
HMAC; dynamic truncation picks four bytes of the tag, and the code is that
31-bit number modulo :math:`10^{\\text{digits}}`. TOTP replaces the counter by
the number of time steps since :math:`T_0`.
"""

import hmac
import math

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import DriftResult

__all__ = [
    "OTP_ALGORITHMS",
    "hotp",
    "hotp_guess_probability",
    "hotp_verify",
    "totp",
    "totp_drift",
    "totp_verify",
]

OTP_ALGORITHMS = ("sha1", "sha256", "sha512")
"""The HMAC hash functions RFC 6238 allows."""

_SECONDS_PER_DAY = 86400


def _check(key: bytes, digits: int, algorithm: str) -> None:
    _validation.byte_string(key, "key", allow_empty=False)
    _validation.integer(digits, "digits", minimum=6)
    if digits > 10:
        raise ValueError("digits must be at most 10")
    if algorithm not in OTP_ALGORITHMS:
        raise ValueError(f"algorithm must be one of {OTP_ALGORITHMS}")


def _real(value: float, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a real number")


def _code(key: bytes, counter: int, digits: int, algorithm: str) -> str:
    tag = hmac.new(key, counter.to_bytes(8, "big"), algorithm).digest()
    offset = tag[-1] & 0x0F
    number = int.from_bytes(tag[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def hotp(key: bytes, counter: int, *, digits: int = 6, algorithm: str = "sha1") -> str:
    """Compute the HOTP code for a counter value.

    .. math::

       \\mathrm{HOTP}(K, C) = \\mathrm{Truncate}(\\mathrm{HMAC}(K, C)) \\bmod 10^{d}.

    Parameters
    ----------
    key : bytes
        The shared secret; not empty.
    counter : int
        The moving factor, encoded as 8 big-endian bytes.
    digits : int, optional
        Code length, 6 to 10.
    algorithm : str, optional
        ``"sha1"`` (RFC 4226), ``"sha256"`` or ``"sha512"``.

    Returns
    -------
    str
        The code, zero-padded to ``digits``.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.hotp(b"12345678901234567890", 0)
    '755224'
    """
    _check(key, digits, algorithm)
    _validation.integer(counter, "counter")
    return _code(key, counter, digits, algorithm)


def hotp_verify(
    key: bytes,
    code: str,
    counter: int,
    *,
    look_ahead: int = 10,
    digits: int = 6,
    algorithm: str = "sha1",
) -> int | None:
    """Check an HOTP code against the server's counter and a look-ahead window.

    A token's counter moves each time its button is pressed, so it can run
    ahead of the server's. RFC 4226 section 7.4 lets the server try the next
    ``look_ahead`` values and resynchronize on a match.

    Parameters
    ----------
    key : bytes
        The shared secret.
    code : str
        The code the user typed.
    counter : int
        The server's next expected counter.
    look_ahead : int, optional
        Extra counter values tried after ``counter``.
    digits, algorithm
        As in :func:`hotp`.

    Returns
    -------
    int or None
        The server's new counter, one past the match, or ``None``.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.hotp_verify(b"12345678901234567890", "969429", 0)
    4
    """
    _check(key, digits, algorithm)
    _validation.integer(counter, "counter")
    _validation.integer(look_ahead, "look_ahead")
    if type(code) is not str:
        raise TypeError("code must be a string")
    for candidate in range(counter, counter + look_ahead + 1):
        if hmac.compare_digest(_code(key, candidate, digits, algorithm), code):
            return candidate + 1
    return None


def hotp_guess_probability(attempts: int, *, look_ahead: int = 10, digits: int = 6) -> float:
    """Chance that blind guessing finds a valid HOTP code.

    RFC 4226 section 7 bounds the success of an attacker allowed ``v``
    attempts against a server that accepts ``s`` counter values by

    .. math::

       \\mathrm{Sec} = \\frac{s \\, v}{10^{d}}.

    Parameters
    ----------
    attempts : int
        Guesses the server allows, at least 1.
    look_ahead : int, optional
        Extra counter values the server accepts, so ``s = look_ahead + 1``.
    digits : int, optional
        Code length.

    Returns
    -------
    float
        The bound, capped at 1.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.hotp_guess_probability(3, look_ahead=0)
    3e-06
    """
    _validation.integer(attempts, "attempts", minimum=1)
    _validation.integer(look_ahead, "look_ahead")
    _validation.integer(digits, "digits", minimum=1)
    return min(1.0, attempts * (look_ahead + 1) / 10.0**digits)


def _step(time: float, step: int, t0: int) -> int:
    _real(time, "time")
    _validation.integer(step, "step", minimum=1)
    _validation.integer(t0, "t0")
    if time < t0:
        raise ValueError("time must not be before t0")
    return math.floor((time - t0) / step)


def totp(
    key: bytes,
    time: float,
    *,
    step: int = 30,
    t0: int = 0,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    """Compute the TOTP code at a Unix time.

    .. math::

       \\mathrm{TOTP}(K, t) = \\mathrm{HOTP}(K, \\lfloor (t - T_0) / X \\rfloor).

    Parameters
    ----------
    key : bytes
        The shared secret.
    time : float
        Seconds since the epoch, at least ``t0``.
    step : int, optional
        The time step :math:`X` in seconds.
    t0 : int, optional
        The time :math:`T_0` steps are counted from.
    digits, algorithm
        As in :func:`hotp`.

    Returns
    -------
    str
        The code.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.totp(b"12345678901234567890", 59, digits=8)
    '94287082'
    """
    _check(key, digits, algorithm)
    return _code(key, _step(time, step, t0), digits, algorithm)


def totp_verify(
    key: bytes,
    code: str,
    time: float,
    *,
    window: int = 1,
    step: int = 30,
    t0: int = 0,
    digits: int = 6,
    algorithm: str = "sha1",
) -> int | None:
    """Check a TOTP code, allowing for a skewed token clock.

    RFC 6238 section 6 recommends accepting codes from a few steps either side
    of the server's own, and remembering the offset that matched.

    Parameters
    ----------
    key : bytes
        The shared secret.
    code : str
        The code the user typed.
    time : float
        The server's Unix time.
    window : int, optional
        Steps tried either side of the current one.
    step, t0, digits, algorithm
        As in :func:`totp`.

    Returns
    -------
    int or None
        The offset in steps of the matching code, nearest first, or ``None``.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> key = b"12345678901234567890"
    >>> auth.totp_verify(key, auth.totp(key, 1000), 1030)
    -1
    """
    _check(key, digits, algorithm)
    _validation.integer(window, "window")
    if type(code) is not str:
        raise TypeError("code must be a string")
    current = _step(time, step, t0)
    for offset in sorted(range(-window, window + 1), key=abs):
        counter = current + offset
        if counter >= 0 and hmac.compare_digest(_code(key, counter, digits, algorithm), code):
            return offset
    return None


def totp_drift(
    key: bytes,
    *,
    drift: float,
    days: int,
    window: int = 1,
    resync: bool = False,
    step: int = 30,
) -> DriftResult:
    """Simulate one login a day from a token whose clock gains ``drift`` seconds a day.

    Each day at noon the token shows its code and the server verifies it. A
    fixed window eventually rejects a drifting token; with ``resync`` the
    server stores the offset of each accepted code and centres the next
    window on it, as RFC 6238 section 6 suggests.

    Parameters
    ----------
    key : bytes
        The shared secret.
    drift : float
        Seconds the token's clock gains per day; negative if it loses time.
    days : int
        Logins simulated, one per day, at least 1.
    window : int, optional
        Steps the server accepts either side of its expected one.
    resync : bool, optional
        Whether the server re-centres on each accepted offset.
    step : int, optional
        The time step in seconds.

    Returns
    -------
    DriftResult
        The skew and outcome of each login.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> result = auth.totp_drift(b"secret", drift=10.0, days=10)
    >>> result.accepted[0], result.accepted[-1]
    (True, False)
    """
    _validation.byte_string(key, "key", allow_empty=False)
    _real(drift, "drift")
    _validation.integer(days, "days", minimum=1)
    _validation.integer(window, "window")
    _validation.integer(step, "step", minimum=1)
    start = 10 * _SECONDS_PER_DAY
    expected = 0
    skews, accepted = [], []
    for day in range(days):
        server = start + day * _SECONDS_PER_DAY + _SECONDS_PER_DAY // 2
        token = server + drift * day
        skew = math.floor(token / step) - math.floor(server / step)
        code = totp(key, token, step=step)
        offset = totp_verify(key, code, server + expected * step, window=window, step=step)
        skews.append(skew)
        accepted.append(offset is not None)
        if resync and offset is not None:
            expected += offset
    return DriftResult(tuple(range(days)), tuple(skews), tuple(accepted), resync)
