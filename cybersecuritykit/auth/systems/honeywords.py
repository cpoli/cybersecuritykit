"""Honeywords: decoy passwords that reveal a stolen password file (Juels and Rivest, 2013).

A. Juels and R. L. Rivest, "Honeywords: Making Password-Cracking
Detectable", Proc. ACM CCS 2013, pp. 145-160. Each account stores ``k``
sweetwords, the real password and ``k - 1`` honeywords, and a separate
honeychecker remembers only which index is real. A thief who cracks the
hashes still has to pick one sweetword per account; a honeyword login raises
an alarm. The generator here is the paper's *chaffing by tail-tweaking*
with ``t = 3``: each of the last three characters is replaced by a random
one of the same class, drawn from a seeded generator.
"""

import random
import string
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import HoneywordAttack, SweetwordSet
from cybersecuritykit.constants import DEFAULT_SEED

__all__ = ["honeychecker_login", "honeyword_attack", "honeywords"]

_TAIL = 3
_SPECIALS = "!#$%&*+-=?@^_~"


def _same_class(character: str) -> str:
    for pool in (string.digits, string.ascii_lowercase, string.ascii_uppercase):
        if character in pool:
            return pool
    return _SPECIALS


def honeywords(password: str, k: int = 20, *, seed: int = DEFAULT_SEED) -> SweetwordSet:
    """Hide ``password`` among ``k - 1`` honeywords made by tweaking its tail.

    Each honeyword keeps all but the last three characters and replaces each
    of those with a random character of the same class (digit, lower case,
    upper case or symbol).

    Parameters
    ----------
    password : str
        The real password, non-empty.
    k : int, optional
        Number of sweetwords, at least 2.
    seed : int, optional
        Seed of the generator; it also places the real password.

    Returns
    -------
    SweetwordSet
        The ``k`` distinct sweetwords and the real one's index.

    Raises
    ------
    ValueError
        If the tail cannot produce ``k`` distinct sweetwords.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> s = auth.honeywords("raka7", 4, seed=1)
    >>> s.sweetwords[s.index], len(set(s.sweetwords))
    ('raka7', 4)
    """
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    _validation.integer(k, "k", minimum=2)
    _validation.seed(seed)
    head, tail = password[:-_TAIL], password[-_TAIL:]
    pools = [_same_class(c) for c in tail]
    capacity = 1
    for pool in pools:
        capacity *= len(pool)
    if capacity < k:
        raise ValueError(f"a {len(tail)}-character tail gives only {capacity} sweetwords, not {k}")
    rng = random.Random(seed)
    words = {password}
    while len(words) < k:
        words.add(head + "".join(rng.choice(pool) for pool in pools))
    decoys = sorted(words - {password})
    rng.shuffle(decoys)
    index = rng.randrange(k)
    decoys.insert(index, password)
    return SweetwordSet(tuple(decoys), index)


def honeychecker_login(sweetwords: SweetwordSet, attempt: str) -> str:
    """Classify a login attempt the way the honeychecker would.

    Parameters
    ----------
    sweetwords : SweetwordSet
        The account's sweetwords.
    attempt : str
        The password typed.

    Returns
    -------
    str
        ``"accept"`` for the real password, ``"alarm"`` for a honeyword and
        ``"reject"`` for anything else.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.honeychecker_login(auth.honeywords("raka7", 4, seed=1), "raka7")
    'accept'
    """
    if not isinstance(attempt, str):
        raise TypeError("attempt must be a str")
    if attempt == sweetwords.sweetwords[sweetwords.index]:
        return "accept"
    return "alarm" if attempt in sweetwords.sweetwords else "reject"


def honeyword_attack(
    passwords: Sequence[str], *, k: int = 20, seed: int = DEFAULT_SEED
) -> HoneywordAttack:
    """Steal a sweetword file and log in once per account with a random sweetword.

    The thief is assumed to have cracked every hash, so each attempt is a
    uniform pick among the ``k`` sweetwords: it succeeds with probability
    :math:`1/k` and otherwise raises an alarm.

    Parameters
    ----------
    passwords : sequence of str
        The accounts' real passwords, at least one.
    k : int, optional
        Sweetwords per account.
    seed : int, optional
        Seed of the generator and the thief's picks.

    Returns
    -------
    HoneywordAttack
        Successes and alarms.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> result = auth.honeyword_attack(auth.synthetic_corpus(100, seed=1), k=10, seed=2)
    >>> result.successes + result.alarms
    100
    """
    if not passwords:
        raise ValueError("passwords must not be empty")
    _validation.seed(seed)
    rng = random.Random(seed)
    successes = alarms = 0
    for password in passwords:
        sweetwords = honeywords(password, k, seed=rng.randrange(2**32))
        if honeychecker_login(sweetwords, rng.choice(sweetwords.sweetwords)) == "accept":
            successes += 1
        else:
            alarms += 1
    return HoneywordAttack(len(passwords), successes, alarms, k)
