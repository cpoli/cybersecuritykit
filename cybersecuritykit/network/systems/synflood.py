"""SYN flooding and Bernstein's SYN cookies (1996).

A listening TCP stack keeps a *backlog* of half-open connections: each SYN
it answers holds a slot until the client's ACK arrives or a timeout (75 s in
4.4BSD) expires. A flood of SYNs from spoofed, silent sources fills the
backlog, and genuine clients are turned away; Panix, a New York ISP, was
knocked off the net this way in September 1996. Bernstein's answer was to
keep no state at all once the backlog is full: encode the connection in the
server's own initial sequence number, and rebuild it from the client's ACK.

The cookie is 32 bits:

* the top 5 bits are :math:`t \\bmod 32`, where :math:`t` counts 64-second
  periods;
* the next 3 bits index the MSS in :data:`SYN_COOKIE_MSS`;
* the low 24 bits are a keyed hash of the addresses, ports and :math:`t`.

The teaching version uses HMAC-SHA256 for that hash and omits the client's
own sequence number, which real stacks add in.

References
----------
D. J. Bernstein, "SYN cookies", https://cr.yp.to/syncookies.html, 1996.
CERT Advisory CA-1996-21, "TCP SYN flooding and IP spoofing attacks",
September 1996.
"""

import hashlib
import heapq
import hmac
import math
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import SynFloodResult
from cybersecuritykit.network.utils.addresses import check_address, check_port, check_time

__all__ = ["SYN_COOKIE_MSS", "SYN_COOKIE_PERIOD", "check_syn_cookie", "syn_cookie", "syn_flood"]

SYN_COOKIE_MSS = (536, 1024, 1220, 1300, 1400, 1440, 1452, 1460)
"""The eight MSS values a cookie can encode in its 3-bit field."""

SYN_COOKIE_PERIOD = 64
"""Seconds per tick of the cookie's 5-bit counter."""

_HANDSHAKE = 0.1  # seconds a genuine client's entry stays half-open


def _check_tuple(four_tuple: tuple[str, int, str, int]) -> None:
    if not isinstance(four_tuple, tuple) or len(four_tuple) != 4:
        raise ValueError("four_tuple must be (src, sport, dst, dport)")
    check_address(four_tuple[0], "four_tuple source")
    check_port(four_tuple[1], "four_tuple source port")
    check_address(four_tuple[2], "four_tuple destination")
    check_port(four_tuple[3], "four_tuple destination port")


def _hash(secret: bytes, four_tuple: tuple[str, int, str, int], counter: int) -> int:
    message = "{}:{}>{}:{}#{}".format(*four_tuple, counter).encode()
    return int.from_bytes(hmac.new(secret, message, hashlib.sha256).digest()[:3], "big")


def _check_secret(secret: bytes) -> None:
    _validation.byte_string(secret, "secret", allow_empty=False)


def syn_cookie(
    secret: bytes, four_tuple: tuple[str, int, str, int], *, mss: int, time: float
) -> int:
    """The server's initial sequence number for a SYN, as a cookie.

    Parameters
    ----------
    secret : bytes
        The server's key.
    four_tuple : tuple of (str, int, str, int)
        Client address and port, server address and port.
    mss : int
        The client's requested maximum segment size; the cookie stores the
        largest :data:`SYN_COOKIE_MSS` entry not above it (536 at least).
    time : float
        Seconds on the server's clock.

    Returns
    -------
    int
        A 32-bit sequence number.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> key, conn = b"k", ("192.0.2.10", 40000, "203.0.113.10", 80)
    >>> cookie = network.syn_cookie(key, conn, mss=1460, time=10.0)
    >>> network.check_syn_cookie(key, conn, cookie + 1, time=20.0)
    1460
    """
    _check_secret(secret)
    _check_tuple(four_tuple)
    _validation.integer(mss, "mss", minimum=1)
    check_time(time)
    index = max((i for i, value in enumerate(SYN_COOKIE_MSS) if value <= mss), default=0)
    counter = math.floor(time / SYN_COOKIE_PERIOD)
    return ((counter % 32) << 27) | (index << 24) | _hash(secret, four_tuple, counter)


def check_syn_cookie(
    secret: bytes, four_tuple: tuple[str, int, str, int], ack: int, *, time: float
) -> int | None:
    """Validate the ACK that completes a cookie handshake.

    Parameters
    ----------
    secret, four_tuple
        As for :func:`syn_cookie`.
    ack : int
        The client's acknowledgment number: the cookie plus one.
    time : float
        Seconds on the server's clock; a cookie is good for the period it was
        made in and the next one.

    Returns
    -------
    int or None
        The encoded MSS, or ``None`` if the ACK does not carry a valid cookie.
    """
    _check_secret(secret)
    _check_tuple(four_tuple)
    _validation.integer(ack, "ack")
    if ack >= 2**32:
        raise ValueError("ack must be below 2**32")
    check_time(time)
    cookie = (ack - 1) % 2**32
    now = math.floor(time / SYN_COOKIE_PERIOD)
    age = (now - (cookie >> 27)) % 32
    counter = now - age
    if age > 1 or cookie & 0xFFFFFF != _hash(secret, four_tuple, counter):
        return None
    return SYN_COOKIE_MSS[(cookie >> 24) & 7]


def syn_flood(
    *,
    backlog: int = 128,
    timeout: float = 75.0,
    attack_rate: float = 200.0,
    legit_rate: float = 5.0,
    duration: float = 60.0,
    syncookies: bool = False,
    seed: int = DEFAULT_SEED,
) -> SynFloodResult:
    """Simulate a listener's backlog under spoofed SYNs and genuine clients.

    Attack SYNs come from spoofed sources that never answer, so each holds
    a backlog slot for ``timeout`` seconds; genuine clients finish their
    handshake in 0.1 s. Both arrive as Poisson processes. When the backlog
    is full a plain stack drops the SYN; a stack with SYN cookies answers it
    statelessly, and a genuine client's ACK then completes the connection.

    Parameters
    ----------
    backlog : int, optional
        Half-open slots.
    timeout : float, optional
        Seconds before a half-open slot is reclaimed.
    attack_rate, legit_rate : float, optional
        SYNs per second from the attacker (may be 0) and from clients.
    duration : float, optional
        Seconds simulated.
    syncookies : bool, optional
        Answer with cookies when the backlog is full.
    seed : int, optional
        Seed of the arrival times.

    Returns
    -------
    SynFloodResult
        How many genuine clients got through.

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.syn_flood(seed=1).success_rate < 0.1
    True
    >>> network.syn_flood(syncookies=True, seed=1).success_rate
    1.0
    """
    _validation.integer(backlog, "backlog", minimum=1)
    _validation.positive(timeout, "timeout")
    if isinstance(attack_rate, bool) or not isinstance(attack_rate, (int, float)):
        raise TypeError("attack_rate must be a real number")
    if not 0 <= attack_rate < float("inf"):
        raise ValueError("attack_rate must be non-negative and finite")
    _validation.positive(legit_rate, "legit_rate")
    _validation.positive(duration, "duration")
    _validation.seed(seed)
    rng = random.Random(seed)
    arrivals: list[tuple[float, bool]] = []
    for rate, legit in ((attack_rate, False), (legit_rate, True)):
        t = rng.expovariate(rate) if rate else duration
        while t < duration:
            arrivals.append((t, legit))
            t += rng.expovariate(rate)
    arrivals.sort()
    expiries: list[float] = []
    attempts = served = peak = cookies = 0
    for t, legit in arrivals:
        while expiries and expiries[0] <= t:
            heapq.heappop(expiries)
        if len(expiries) < backlog:
            heapq.heappush(expiries, t + (_HANDSHAKE if legit else timeout))
            peak = max(peak, len(expiries))
            served += legit
        elif syncookies:
            cookies += 1
            served += legit
        attempts += legit
    rate_served = served / attempts if attempts else 1.0
    return SynFloodResult(syncookies, attempts, served, rate_served, peak, cookies)
