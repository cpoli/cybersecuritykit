"""Newsome, Karp and Song's Polygraph: signatures for polymorphic worms.

A polymorphic worm re-encodes itself on every copy, so no single long
substring is common to all of them. But an exploit has to keep a few bytes
fixed to work at all: the protocol framing, the vulnerable field, a return
address. Polygraph (2005) extracted those short invariant *tokens* from a
pool of suspicious flows and combined them into a conjunction (every token
present) or a token subsequence (every token, in order), which match every
copy and almost no benign traffic.

The "worm" here is a toy: an HTTP request with random filler around two
fixed byte strings standing in for a framing and a return address. Nothing
in it executes.
"""

import random
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED, EXAMPLE_DOMAIN
from cybersecuritykit.detection.core.base import PolygraphSignature

__all__ = [
    "SIGNATURE_KINDS",
    "extract_tokens",
    "polygraph_signature",
    "polymorphic_worm",
    "signature_matches",
]

SIGNATURE_KINDS = ("longest", "conjunction", "subsequence")
"""Signature classes compared by Polygraph."""

_INVARIANTS = (b"\xde\xad\xbe\xef", b"\x13\x37\x13\x37")
_LETTERS = b"abcdefghijklmnopqrstuvwxyz"


def polymorphic_worm(count: int = 10, *, seed: int = DEFAULT_SEED) -> tuple[bytes, ...]:
    """Copies of a toy polymorphic payload, each with fresh random filler.

    Every copy is ``GET /toy.cgi?q=`` followed by filler, a fixed 4-byte
    token, more filler, a second fixed token, and the HTTP trailer for
    ``www.example.test``. Filler lengths and letters vary per copy.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> a, b = detection.polymorphic_worm(2, seed=1)
    >>> a != b, a.startswith(b"GET /toy.cgi?q="), b"\\xde\\xad\\xbe\\xef" in b
    (True, True, True)
    """
    _validation.integer(count, "count", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)

    def filler() -> bytes:
        return bytes(rng.choice(_LETTERS) for _ in range(rng.randint(8, 24)))

    trailer = b" HTTP/1.1\r\nHost: www." + EXAMPLE_DOMAIN.encode() + b"\r\n\r\n"
    return tuple(
        b"GET /toy.cgi?q=" + filler() + _INVARIANTS[0] + filler() + _INVARIANTS[1] + trailer
        for _ in range(count)
    )


def _check_samples(values: Iterable[bytes], name: str) -> tuple[bytes, ...]:
    samples = tuple(values)
    if not samples:
        raise ValueError(f"{name} must not be empty")
    for sample in samples:
        _validation.byte_string(sample, name)
    return samples


def extract_tokens(samples: Iterable[bytes], *, min_length: int = 3) -> tuple[bytes, ...]:
    """The maximal substrings of at least ``min_length`` bytes found in every sample.

    A token is kept when it is not part of a longer common substring.
    Tokens come in the order of their first occurrence in the first sample.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.extract_tokens([b"xxABCDyyEFG", b"EFGzzABCDw"])
    (b'ABCD', b'EFG')
    """
    pool = _check_samples(samples, "samples")
    _validation.integer(min_length, "min_length", minimum=1)
    first = pool[0]
    common = set()
    for start in range(len(first)):
        for end in range(len(first), start + min_length - 1, -1):
            piece = first[start:end]
            if all(piece in sample for sample in pool[1:]):
                common.add(piece)
                break
    maximal = [t for t in common if not any(t != u and t in u for u in common)]
    return tuple(sorted(maximal, key=lambda token: (first.index(token), -len(token))))


def signature_matches(kind: str, tokens: tuple[bytes, ...], payload: bytes) -> bool:
    """Whether ``payload`` matches a signature of the given kind.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.signature_matches("subsequence", (b"AB", b"CD"), b"CD..AB")
    False
    >>> detection.signature_matches("conjunction", (b"AB", b"CD"), b"CD..AB")
    True
    """
    if kind not in SIGNATURE_KINDS:
        raise ValueError(f"kind must be one of {SIGNATURE_KINDS}")
    _validation.byte_string(payload, "payload")
    if not tokens:
        raise ValueError("tokens must not be empty")
    if kind == "longest":
        return max(tokens, key=len) in payload
    if kind == "conjunction":
        return all(token in payload for token in tokens)
    position = 0
    for token in tokens:
        found = payload.find(token, position)
        if found < 0:
            return False
        position = found + len(token)
    return True


def polygraph_signature(
    suspicious: Iterable[bytes],
    benign: Iterable[bytes],
    *,
    kind: str = "conjunction",
    min_length: int = 3,
) -> PolygraphSignature:
    """Build a signature from the suspicious pool and score it on both pools.

    Parameters
    ----------
    suspicious : iterable of bytes
        Payloads of flows believed to be the worm.
    benign : iterable of bytes
        Payloads of normal flows, to measure false positives.
    kind : str, optional
        One of :data:`SIGNATURE_KINDS`; ``"longest"`` keeps only the longest token.
    min_length : int, optional
        Shortest token kept.

    Returns
    -------
    PolygraphSignature

    References
    ----------
    J. Newsome, B. Karp and D. Song, "Polygraph: automatically generating
    signatures for polymorphic worms", *IEEE Symposium on Security and
    Privacy*, 226-241, 2005.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> worms = detection.polymorphic_worm(5, seed=1)
    >>> benign = [b"GET /index.html HTTP/1.1\\r\\nHost: www.example.test\\r\\n\\r\\n"]
    >>> signature = detection.polygraph_signature(worms, benign)
    >>> signature.false_negatives, signature.false_positives
    (0.0, 0.0)
    """
    worms = _check_samples(suspicious, "suspicious")
    normal = _check_samples(benign, "benign")
    if kind not in SIGNATURE_KINDS:
        raise ValueError(f"kind must be one of {SIGNATURE_KINDS}")
    tokens = extract_tokens(worms, min_length=min_length)
    if not tokens:
        raise ValueError("the suspicious pool shares no token of min_length bytes")
    if kind == "longest":
        tokens = (max(tokens, key=len),)
    missed = sum(not signature_matches(kind, tokens, worm) for worm in worms)
    hits = sum(signature_matches(kind, tokens, payload) for payload in normal)
    return PolygraphSignature(kind, tokens, missed / len(worms), hits / len(normal))
