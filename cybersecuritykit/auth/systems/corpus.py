"""Synthetic password corpora from a seeded model of how users choose passwords.

No real password list is shipped or used. Users pick a base word from a
pronounceable synthetic vocabulary with Zipf popularity, then decorate it the
way studies of leaked corpora describe: digits appended, a second word, a
capital first letter, a trailing symbol when a policy demands one. The
policies follow Komanduri et al., "Of passwords and people: measuring the
effect of password-composition policies", *CHI 2011*, pp. 2595-2604.
"""

import random
from collections.abc import Sequence
from itertools import accumulate

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED

__all__ = [
    "POLICIES",
    "complies",
    "synthetic_corpus",
    "synthetic_vocabulary",
]

POLICIES = ("none", "basic8", "basic16", "comprehensive8")
"""The composition policies, in order.

No rule, then Komanduri's ``basic8``, ``basic16`` and ``comprehensive8``.
"""

_CONSONANTS = "bdfgklmnprstvz"
_VOWELS = "aeiou"
_DIGITS = ("1", "123", "12", "2", "7", "11", "13", "01", "22", "5", "99", "1234")
_SYMBOLS = ("!", "@", "#", "$", "*", ".")


def synthetic_vocabulary(size: int, seed: int = DEFAULT_SEED) -> tuple[str, ...]:
    """Make ``size`` distinct pronounceable pseudo-words of two or three syllables.

    Parameters
    ----------
    size : int
        Words wanted, 1 to 10000.
    seed : int, optional
        Seed of the word generator.

    Returns
    -------
    tuple of str
        Lower-case words, in the order they were drawn; that order is their popularity rank.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.synthetic_vocabulary(3, seed=1)
    ('raka', 'vono', 'dobo')
    """
    _validation.integer(size, "size", minimum=1)
    if size > 10000:
        raise ValueError("size must be at most 10000")
    _validation.seed(seed)
    rng = random.Random(seed)
    words: dict[str, None] = {}
    while len(words) < size:
        syllables = rng.choice((2, 2, 3))
        words.setdefault(
            "".join(rng.choice(_CONSONANTS) + rng.choice(_VOWELS) for _ in range(syllables))
        )
    return tuple(words)


def _zipf(rng: random.Random, items: Sequence[str], weights: list[float]) -> str:
    return rng.choices(items, cum_weights=weights)[0]


def synthetic_corpus(
    n: int,
    *,
    policy: str = "none",
    vocabulary_size: int = 1000,
    exponent: float = 1.0,
    vocabulary_seed: int = DEFAULT_SEED,
    seed: int = DEFAULT_SEED,
) -> tuple[str, ...]:
    """Draw ``n`` passwords from the seeded user model under a composition policy.

    The base word has rank :math:`r` with probability proportional to
    :math:`r^{-s}`. Without a rule, users pick a bare word, a word with
    digits, two words, or a capitalized word with digits. ``basic8`` and
    ``basic16`` make them pad short choices with digits or more words;
    ``comprehensive8`` makes them capitalize, add digits and end with a
    symbol, the predictable compliance Komanduri et al. observed.

    Parameters
    ----------
    n : int
        Passwords to draw, at least 1.
    policy : str, optional
        One of :data:`POLICIES`.
    vocabulary_size : int, optional
        Words in the vocabulary, as in :func:`synthetic_vocabulary`.
    exponent : float, optional
        Zipf exponent :math:`s` of word popularity; positive.
    vocabulary_seed : int, optional
        Seed of the vocabulary, shared by corpora that model the same population.
    seed : int, optional
        Seed of the users' choices.

    Returns
    -------
    tuple of str
        One password per user.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> corpus = auth.synthetic_corpus(5, policy="comprehensive8", seed=1)
    >>> all(auth.complies(p, "comprehensive8") for p in corpus)
    True
    """
    _validation.integer(n, "n", minimum=1)
    if policy not in POLICIES:
        raise ValueError(f"policy must be one of {POLICIES}")
    _validation.positive(exponent, "exponent")
    _validation.seed(seed)
    words = synthetic_vocabulary(vocabulary_size, vocabulary_seed)
    weights = list(accumulate(r**-exponent for r in range(1, len(words) + 1)))
    digit_weights = list(accumulate(1 / r for r in range(1, len(_DIGITS) + 1)))
    symbol_weights = list(accumulate(1 / r for r in range(1, len(_SYMBOLS) + 1)))
    rng = random.Random(seed)

    def word() -> str:
        return _zipf(rng, words, weights)

    def digits() -> str:
        return _zipf(rng, _DIGITS, digit_weights)

    passwords = []
    for _ in range(n):
        if policy == "comprehensive8":
            password = word().capitalize() + digits()
            while len(password) < 7:
                password += digits()
            password += _zipf(rng, _SYMBOLS, symbol_weights)
        else:
            u = rng.random()
            if u < 0.45:
                password = word()
            elif u < 0.75:
                password = word() + digits()
            elif u < 0.9:
                password = word() + word()
            else:
                password = word().capitalize() + digits()
            minimum = {"none": 0, "basic8": 8, "basic16": 16}[policy]
            while len(password) < minimum:
                password += word() if policy == "basic16" and rng.random() < 0.7 else digits()
        passwords.append(password)
    return tuple(passwords)


def complies(password: str, policy: str) -> bool:
    """Check a password against a composition policy.

    ``basic8`` and ``basic16`` require at least 8 and 16 characters.
    ``comprehensive8`` requires 8 characters with an upper-case letter, a
    lower-case letter, a digit and a symbol; Komanduri et al.'s version also
    forbids dictionary words, which the toy leaves out.

    Parameters
    ----------
    password : str
        The candidate.
    policy : str
        One of :data:`POLICIES`.

    Returns
    -------
    bool
        Whether the password satisfies the policy.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.complies("Password1!", "comprehensive8"), auth.complies("password", "basic16")
    (True, False)
    """
    if type(password) is not str:
        raise TypeError("password must be a string")
    if policy not in POLICIES:
        raise ValueError(f"policy must be one of {POLICIES}")
    if policy == "none":
        return True
    if policy == "basic16":
        return len(password) >= 16
    if len(password) < 8:
        return False
    if policy == "basic8":
        return True
    return (
        any(c.isupper() for c in password)
        and any(c.islower() for c in password)
        and any(c.isdigit() for c in password)
        and any(not c.isalnum() for c in password)
    )
