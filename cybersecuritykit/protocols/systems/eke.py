"""Encrypted key exchange (Bellovin and Merritt, 1992) against offline dictionary attacks.

A password-based challenge-response login, :math:`C \\to S: H_{pw}(c)`,
lets anyone who records one run test every dictionary word offline. EKE
instead masks each Diffie-Hellman public value with the password,
:math:`A \\to B: P(g^a)`. Unmasking with a wrong guess gives another
random-looking group element, and checking a guess would need
:math:`g^{ab}`, which the eavesdropper cannot compute. So the transcript
rules out no guess, and the attacker is back to online guessing.

The toy mask multiplies by a password-derived group element, and the
generator is a primitive root of the whole group :math:`\\mathbb{Z}_p^*`:
with a subgroup generator, wrongly unmasked values would often fall
outside the subgroup and reveal the guess (the partition attack Bellovin
and Merritt describe).
"""

import functools
import hashlib
import hmac
import itertools
import random
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import DHGroup, DictionaryAttackResult, EKEResult
from cybersecuritykit.protocols.systems.diffie_hellman import dh_group
from cybersecuritykit.protocols.utils.symmetric import hkdf
from cybersecuritykit.protocols.utils.trace import transcript

__all__: list[str] = ["dictionary_attack", "eke_exchange"]

_ATTACKS = ("challenge-response", "eke")


@functools.lru_cache(maxsize=16)
def _primitive_root(group: DHGroup) -> int:
    # For p = 2q + 1, g generates Z_p^* exactly when g^2 != 1 and g^q != 1.
    return next(
        g for g in itertools.count(2) if pow(g, 2, group.p) != 1 and pow(g, group.q, group.p) != 1
    )


def _mask(password: str, group: DHGroup) -> int:
    digest = hkdf(password.encode(), info=b"eke mask", length=group.bits // 8 + 8)
    return int.from_bytes(digest, "big") % (group.p - 1) + 1


def _password(value: str, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _run(password_a: str, password_b: str, group: DHGroup, seed: int) -> tuple[EKEResult, int, int]:
    rng = random.Random(seed)
    g, p = _primitive_root(group), group.p
    a, b = rng.randrange(2, p - 1), rng.randrange(2, p - 1)
    sent_a = pow(g, a, p) * _mask(password_a, group) % p
    sent_b = pow(g, b, p) * _mask(password_b, group) % p
    bob_key = pow(sent_a * pow(_mask(password_b, group), -1, p) % p, b, p)
    alice_key = pow(sent_b * pow(_mask(password_a, group), -1, p) % p, a, p)
    messages = [
        ("A", "B", "A, P(g^a)"),
        ("B", "A", "P(g^b), {Nb}K"),
        ("A", "B", "{Na, Nb}K"),
        ("B", "A", "{Na}K"),
    ]
    result = EKEResult(alice_key, bob_key, alice_key == bob_key, transcript(messages))
    return result, sent_a, sent_b


def eke_exchange(
    password_a: str,
    password_b: str,
    *,
    group: DHGroup | None = None,
    seed: int = DEFAULT_SEED,
) -> EKEResult:
    """Run DH-EKE between A, holding ``password_a``, and B, holding ``password_b``.

    Both sides derive the same key only when the passwords match.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.eke_exchange("swordfish", "swordfish", seed=1).agreed
    True
    >>> protocols.eke_exchange("swordfish", "Swordfish", seed=1).agreed
    False

    References
    ----------
    S. M. Bellovin and M. Merritt, "Encrypted key exchange: password-based
    protocols secure against dictionary attacks", IEEE Symposium on
    Security and Privacy, 1992, pp. 72-84.
    """
    _password(password_a, "password_a")
    _password(password_b, "password_b")
    _validation.seed(seed)
    return _run(password_a, password_b, group or dh_group(), seed)[0]


def dictionary_attack(
    dictionary: Iterable[str],
    password: str,
    *,
    protocol: str = "challenge-response",
    group: DHGroup | None = None,
    seed: int = DEFAULT_SEED,
) -> DictionaryAttackResult:
    """Record one login with ``password`` and test every dictionary word against it offline.

    Parameters
    ----------
    dictionary : iterable of str
        The attacker's guesses.
    password : str
        The user's real password.
    protocol : {"challenge-response", "eke"}
        ``"challenge-response"`` records :math:`(c, \\mathrm{HMAC}_{pw}(c))`;
        ``"eke"`` records the two masked public values.
    group : DHGroup, optional
        The EKE group; defaults to
        :func:`~cybersecuritykit.protocols.systems.diffie_hellman.dh_group`.
    seed : int
        Seeds the recorded login.

    Returns
    -------
    DictionaryAttackResult
        The words consistent with the recording.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> words = ["123456", "password", "qwerty"]
    >>> protocols.dictionary_attack(words, "qwerty").recovered
    'qwerty'
    >>> len(protocols.dictionary_attack(words, "qwerty", protocol="eke").candidates)
    3
    """
    if protocol not in _ATTACKS:
        raise ValueError(f"protocol must be one of {_ATTACKS}, not {protocol!r}")
    _password(password, "password")
    _validation.seed(seed)
    words = tuple(dictionary)
    if protocol == "challenge-response":
        challenge = random.Random(seed).randbytes(16)
        response = hmac.new(password.encode(), challenge, hashlib.sha256).digest()
        candidates = tuple(
            w
            for w in words
            if hmac.compare_digest(
                hmac.new(w.encode(), challenge, hashlib.sha256).digest(), response
            )
        )
    else:
        g = group or dh_group()
        _, sent_a, sent_b = _run(password, password, g, seed)
        # Each guess unmasks both values to valid group elements, and no
        # guess can be confirmed without g^ab: every word survives.
        candidates = tuple(
            w
            for w in words
            if sent_a * pow(_mask(w, g), -1, g.p) % g.p > 0
            and sent_b * pow(_mask(w, g), -1, g.p) % g.p > 0
        )
    recovered = candidates[0] if len(candidates) == 1 else None
    return DictionaryAttackResult(protocol, candidates, len(words), recovered)
