r"""Keystroke timing over an interactive channel (Song, Wagner and Tian, 2001).

SSH sent each keystroke of an interactive session in its own encrypted
packet, so an eavesdropper saw the gaps between key presses even while the
password was hidden. Those gaps depend on the keys: two keys typed with
different hands follow each other faster than two typed with one finger.
Song, Wagner and Tian modelled each key-pair class's latency as Gaussian and
used a hidden Markov model to rank candidate passwords; with a dictionary of
candidates the ranking reduces to the likelihood

.. math::

   \log L(w) = \sum_{i} \left[ -\frac{(t_i - \mu_{c_i})^2}{2 \sigma_{c_i}^2}
               - \log\!\left(\sigma_{c_i} \sqrt{2\pi}\right) \right],
               \qquad c_i = c(w_i, w_{i+1}),

where :math:`c` is the class of a key pair. The typist here is a model, not
a recording: QWERTY hands and fingers, and Gaussian latencies per class.
"""

import math
import random
from itertools import pairwise

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.sidechannel.core.base import KeystrokeResult

__all__: list[str] = ["KEY_PAIR_LATENCIES", "keystroke_attack", "keystroke_latencies"]

#: Mean and standard deviation (ms) of the latency for each key-pair class.
KEY_PAIR_LATENCIES: dict[str, tuple[float, float]] = {
    "alternate hands": (110.0, 30.0),
    "same hand": (150.0, 35.0),
    "same finger": (200.0, 40.0),
    "repeat": (170.0, 30.0),
}

_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
# Touch-typing finger for each column: 0-3 left hand, 4-7 right hand.
_FINGER_OF_COLUMN = (0, 1, 2, 3, 3, 4, 4, 5, 6, 7)
_FINGER = {key: _FINGER_OF_COLUMN[col] for row in _ROWS for col, key in enumerate(row)}


def _check_word(word: str, name: str) -> None:
    if not isinstance(word, str):
        raise TypeError(f"{name} must be a str")
    if len(word) < 2 or any(c not in _FINGER for c in word):
        raise ValueError(f"{name} must be at least two lowercase letters a-z")


def _key_class(a: str, b: str) -> str:
    if a == b:
        return "repeat"
    fa, fb = _FINGER[a], _FINGER[b]
    if fa == fb:
        return "same finger"
    return "same hand" if (fa < 4) == (fb < 4) else "alternate hands"


def keystroke_latencies(word: str, *, seed: int = DEFAULT_SEED) -> tuple[float, ...]:
    """Inter-keystroke gaps of a simulated typist entering ``word``.

    Parameters
    ----------
    word : str
        At least two lowercase letters.
    seed : int
        Seed of the typist's variation.

    Returns
    -------
    tuple of float
        ``len(word) - 1`` latencies in milliseconds, each drawn from
        :data:`KEY_PAIR_LATENCIES` for its key pair and floored at 1 ms.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> len(sidechannel.keystroke_latencies("hunter"))
    5
    """
    _check_word(word, "word")
    _validation.seed(seed)
    rng = random.Random(seed)
    gaps = []
    for a, b in pairwise(word):
        mu, sigma = KEY_PAIR_LATENCIES[_key_class(a, b)]
        gaps.append(max(rng.gauss(mu, sigma), 1.0))
    return tuple(gaps)


def keystroke_attack(latencies: tuple[float, ...], dictionary: list[str]) -> KeystrokeResult:
    """Rank dictionary words by the likelihood of the observed keystroke gaps.

    Parameters
    ----------
    latencies : tuple of float
        Observed gaps in milliseconds, one fewer than the password's length.
    dictionary : list of str
        Candidate passwords; those of the wrong length are skipped.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.KeystrokeResult

    Raises
    ------
    ValueError
        If no candidate has the observed length.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> gaps = sidechannel.keystroke_latencies("dragon", seed=3)
    >>> sidechannel.keystroke_attack(gaps, ["dragon", "aaaaaa", "monkey"]).candidates[0]
    'dragon'
    """
    if not isinstance(latencies, tuple) or not latencies:
        raise ValueError("latencies must be a non-empty tuple")
    for t in latencies:
        _validation.positive(t, "latency")
    for word in dictionary:
        _check_word(word, "dictionary word")
    scored = []
    for word in dict.fromkeys(dictionary):
        if len(word) != len(latencies) + 1:
            continue
        total = 0.0
        for t, (a, b) in zip(latencies, pairwise(word), strict=True):
            mu, sigma = KEY_PAIR_LATENCIES[_key_class(a, b)]
            total += -0.5 * ((t - mu) / sigma) ** 2 - math.log(sigma * math.sqrt(2 * math.pi))
        scored.append((total, word))
    if not scored:
        raise ValueError("no dictionary word matches the number of keystrokes")
    scored.sort(key=lambda s: (-s[0], s[1]))
    return KeystrokeResult(
        candidates=tuple(w for _, w in scored), log_likelihoods=tuple(s for s, _ in scored)
    )
