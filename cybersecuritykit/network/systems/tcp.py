"""Morris's TCP sequence-number prediction (1985) and the RFC 1948 defence.

R. T. Morris, "A weakness in the 4.2BSD Unix TCP/IP software", AT&T Bell
Laboratories Computing Science Technical Report 117 (1985). A server
``rsh``-trusts host *T*. The attacker opens one genuine connection to learn
the server's current initial sequence number (ISN), then sends a SYN that
claims to come from *T*. The server's SYN-ACK goes to *T*, so the attacker
never sees it, but 4.2BSD's ISN is a counter that grows by 128 a second and
64 a connection, so the attacker can predict it and acknowledge blind. If *T*
is up, its RST tears the half-open connection down, so Morris silenced *T*
first; Bellovin's "Security problems in the TCP/IP protocol suite" (1989)
describes both steps.

S. Bellovin, RFC 1948, "Defending against sequence number attacks" (1996),
keeps the clock but adds a keyed hash of the connection's 4-tuple, so a
connection from the attacker's own address reveals nothing about the ISN of
a connection that claims to be from *T*.

The simulation models only the sequence numbers. The trusted command the
attacker would inject is never modelled; no ``rsh`` exists here.
"""

import hashlib
import hmac
import math
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.network.core.base import SequencePredictionResult
from cybersecuritykit.network.utils.addresses import check_address, check_port, check_time

__all__ = ["ISN_SCHEMES", "initial_sequence_number", "sequence_prediction"]

ISN_SCHEMES = ("bsd42", "rfc1948")
"""ISN generators: 4.2BSD's counter and RFC 1948's clock plus keyed hash."""

BSD_TICK = 128
"""4.2BSD's per-second ISN increment; each new connection adds half of it."""

RFC1948_CLOCK = 250_000
"""RFC 1948's clock ticks every 4 microseconds."""

SERVER = ("203.0.113.10", 514)
TRUSTED = ("203.0.113.20", 1023)
ATTACKER = "198.51.100.66"


def _check_scheme(scheme: str) -> None:
    if scheme not in ISN_SCHEMES:
        raise ValueError(f"scheme must be one of {ISN_SCHEMES}")


def initial_sequence_number(
    scheme: str,
    *,
    time: float,
    connections: int = 0,
    four_tuple: tuple[str, int, str, int] | None = None,
    secret: bytes = b"",
) -> int:
    r"""The ISN a host picks for a new connection.

    ``"bsd42"`` is :math:`128 \lfloor t \rfloor + 64 c \bmod 2^{32}` after
    ``c`` earlier connections. ``"rfc1948"`` is
    :math:`\lfloor 250000\, t \rfloor + F(\text{4-tuple}, \text{secret}) \bmod 2^{32}`,
    with :math:`F` the first 32 bits of HMAC-SHA256 (RFC 1948 suggested MD5;
    RFC 6528 asks for any keyed pseudo-random function).

    Parameters
    ----------
    scheme : str
        One of :data:`ISN_SCHEMES`.
    time : float
        Seconds since boot.
    connections : int, optional
        Connections opened so far (``"bsd42"`` only).
    four_tuple : tuple of (str, int, str, int), optional
        Source address and port, destination address and port (``"rfc1948"``).
    secret : bytes, optional
        The host's secret key (``"rfc1948"``).

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.initial_sequence_number("bsd42", time=3.7, connections=2)
    512
    """
    _check_scheme(scheme)
    check_time(time)
    _validation.integer(connections, "connections")
    if scheme == "bsd42":
        return (BSD_TICK * math.floor(time) + BSD_TICK // 2 * connections) % 2**32
    if four_tuple is None:
        raise ValueError("rfc1948 needs the connection's four_tuple")
    _validation.byte_string(secret, "secret")
    if not secret:
        raise ValueError("rfc1948 needs a non-empty secret")
    src, sport, dst, dport = four_tuple
    check_address(src, "source")
    check_address(dst, "destination")
    check_port(sport, "sport")
    check_port(dport, "dport")
    message = f"{src}:{sport}>{dst}:{dport}".encode()
    offset = int.from_bytes(hmac.new(secret, message, hashlib.sha256).digest()[:4], "big")
    return (math.floor(RFC1948_CLOCK * time) + offset) % 2**32


def _candidates(observed: int, guesses: int) -> tuple[int, ...]:
    # Elapsed seconds k and intervening connections m, most likely first.
    pairs = sorted(
        ((k, m) for k in range(guesses) for m in range(guesses)), key=lambda p: (sum(p), p[1])
    )
    return tuple(
        (observed + BSD_TICK * k + BSD_TICK // 2 * (1 + m)) % 2**32 for k, m in pairs[:guesses]
    )


def sequence_prediction(
    scheme: str = "bsd42",
    *,
    guesses: int = 8,
    silence_trusted: bool = True,
    background_rate: float = 0.2,
    seed: int = DEFAULT_SEED,
) -> SequencePredictionResult:
    """Run Morris's blind-spoofing attack on a simulated server.

    The attacker connects from ``198.51.100.66`` to the server
    ``203.0.113.10:514`` and reads its ISN, waits a random 0 to 2 seconds
    (during which other clients open connections at ``background_rate``),
    sends a SYN forged from the trusted host ``203.0.113.20``, and then
    acknowledges the most likely ISNs one guess at a time, assuming 4.2BSD's
    counter. The trusted host resets the forged connection unless the
    attacker has silenced it.

    Parameters
    ----------
    scheme : str, optional
        The server's ISN generator, one of :data:`ISN_SCHEMES`.
    guesses : int, optional
        Blind ACKs the attacker may send, at least 1.
    silence_trusted : bool, optional
        Whether the trusted host has been flooded into silence.
    background_rate : float, optional
        Other clients' connections per second, which shift the counter.
    seed : int, optional
        Seed of the timing, the counter state and the server's secret.

    Returns
    -------
    SequencePredictionResult

    Examples
    --------
    >>> from cybersecuritykit import network
    >>> network.sequence_prediction("bsd42", guesses=16, seed=4).success
    True
    >>> network.sequence_prediction("rfc1948", guesses=16, seed=4).reason
    'no guess matched'
    """
    _check_scheme(scheme)
    _validation.integer(guesses, "guesses", minimum=1)
    if isinstance(background_rate, bool) or not isinstance(background_rate, (int, float)):
        raise TypeError("background_rate must be a real number")
    if not 0 <= background_rate < float("inf"):
        raise ValueError("background_rate must be non-negative and finite")
    _validation.seed(seed)
    rng = random.Random(seed)
    secret = rng.getrandbits(128).to_bytes(16, "big")
    t0 = rng.uniform(0, 10_000)
    count = rng.randrange(10_000)
    delay = rng.uniform(0, 2)
    extra = 0
    if background_rate > 0:
        t = rng.expovariate(background_rate)
        while t < delay:
            extra += 1
            t += rng.expovariate(background_rate)
    own = (ATTACKER, rng.randrange(1024, 65536), *SERVER)
    spoofed = (*TRUSTED, *SERVER)
    observed = initial_sequence_number(
        scheme, time=t0, connections=count, four_tuple=own, secret=secret
    )
    actual = initial_sequence_number(
        scheme, time=t0 + delay, connections=count + 1 + extra, four_tuple=spoofed, secret=secret
    )
    predictions = _candidates(observed, guesses)
    if not silence_trusted:
        return SequencePredictionResult(
            scheme, observed, actual, predictions, 0, 3, False, "reset by trusted host"
        )
    if actual in predictions:
        used = predictions.index(actual) + 1
        return SequencePredictionResult(
            scheme, observed, actual, predictions, used, 3 + used, True, "predicted"
        )
    return SequencePredictionResult(
        scheme, observed, actual, predictions, guesses, 3 + guesses, False, "no guess matched"
    )
