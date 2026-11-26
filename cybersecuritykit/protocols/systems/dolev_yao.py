"""The Dolev-Yao attacker (1983): what can be learnt from messages without breaking crypto.

Messages are symbolic terms (:class:`~cybersecuritykit.protocols.core.base.Atom`,
:class:`~cybersecuritykit.protocols.core.base.Pair`,
:class:`~cybersecuritykit.protocols.core.base.Encrypted` and the key terms).
The attacker controls the network: it reads every message, splits pairs,
decrypts when it holds the right key, and builds new messages from what it
knows. Encryption is perfect, so a term is derivable only by these rules.
"""

from collections.abc import Iterable

from cybersecuritykit.protocols.core.base import (
    DolevYaoResult,
    Encrypted,
    Pair,
    PrivateKey,
    PublicKey,
    Term,
)

__all__: list[str] = [
    "dolev_yao",
    "dolev_yao_closure",
    "dolev_yao_derivable",
    "pair",
]


def pair(*terms: Term) -> Term:
    """Right-nested pairing, so ``pair(x, y, z)`` is :math:`\\langle x, \\langle y, z \\rangle\\rangle`.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> str(protocols.pair(protocols.Atom("Na"), protocols.Atom("A")))
    'Na, A'
    """
    if not terms:
        raise ValueError("pair needs at least one term")
    result = terms[-1]
    for term in reversed(terms[:-1]):
        result = Pair(term, result)
    return result


def _decryption_key(key: Term) -> Term:
    if isinstance(key, PublicKey):
        return PrivateKey(key.owner)
    if isinstance(key, PrivateKey):
        return PublicKey(key.owner)
    return key


def _synthesizable(target: Term, knowledge: frozenset[Term]) -> bool:
    if target in knowledge:
        return True
    if isinstance(target, Pair):
        return _synthesizable(target.left, knowledge) and _synthesizable(target.right, knowledge)
    if isinstance(target, Encrypted):
        return _synthesizable(target.body, knowledge) and _synthesizable(target.key, knowledge)
    return False


def _checked(knowledge: Iterable[Term]) -> frozenset[Term]:
    terms = frozenset(knowledge)
    for term in terms:
        if not isinstance(term, Term):
            raise TypeError(f"knowledge must contain Term objects, not {type(term).__name__}")
    return terms


def dolev_yao_closure(knowledge: Iterable[Term]) -> tuple[frozenset[Term], tuple[int, ...]]:
    """Close a knowledge set under analysis: projection and decryption with known keys.

    Returns the closed set and its size after each round, starting with the
    initial size. Each round applies every rule once to the current set.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> Atom, Enc = protocols.Atom, protocols.Encrypted
    >>> closed, sizes = protocols.dolev_yao_closure({Enc(Atom("m"), Atom("k")), Atom("k")})
    >>> Atom("m") in closed, sizes
    (True, (2, 3))
    """
    current = _checked(knowledge)
    sizes = [len(current)]
    while True:
        learnt: set[Term] = set()
        for term in current:
            if isinstance(term, Pair):
                learnt.update((term.left, term.right))
            elif isinstance(term, Encrypted) and _synthesizable(
                _decryption_key(term.key), current
            ):
                learnt.add(term.body)
        if learnt <= current:
            return current, tuple(sizes)
        current = current | learnt
        sizes.append(len(current))


def dolev_yao_derivable(knowledge: Iterable[Term], target: Term) -> bool:
    """Whether the attacker can derive ``target``: analyse, then synthesize.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> Atom, Enc, Pk = protocols.Atom, protocols.Encrypted, protocols.PublicKey
    >>> protocols.dolev_yao_derivable({Enc(Atom("Nb"), Pk("B"))}, Atom("Nb"))
    False
    """
    closed, _ = dolev_yao_closure(knowledge)
    return _synthesizable(target, closed)


def dolev_yao(knowledge: Iterable[Term], target: Term) -> DolevYaoResult:
    """Decide derivability and report the closed knowledge and its growth.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> Atom, Enc, Pk, Sk = protocols.Atom, protocols.Encrypted, protocols.PublicKey, protocols.PrivateKey
    >>> result = protocols.dolev_yao({Enc(Atom("K"), Pk("I")), Sk("I")}, Atom("K"))
    >>> result.derivable, result.sizes
    (True, (2, 3))

    References
    ----------
    D. Dolev and A. C. Yao, "On the security of public key protocols",
    IEEE Transactions on Information Theory 29(2), 1983, pp. 198-208.
    """
    closed, sizes = dolev_yao_closure(knowledge)
    return DolevYaoResult(target, _synthesizable(target, closed), closed, len(sizes), sizes)
