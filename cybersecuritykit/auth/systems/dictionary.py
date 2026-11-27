"""Dictionary attacks with mangling rules (Klein, 1990).

D. V. Klein, "Foiling the cracker: a survey of, and improvements to, password
security", *Proceedings of the USENIX UNIX Security Workshop II* (1990).
Klein ran a dictionary, and the same dictionary transformed by simple rules
(capitalization, reversal, appended digits, letter-for-digit swaps), against
about 15,000 real password entries and recovered roughly a quarter of them.
The toy rules are a small subset of his, applied to synthetic words.
"""

from collections.abc import Callable, Iterable, Sequence

from cybersecuritykit.auth.core.base import CrackResult, PasswordFile
from cybersecuritykit.auth.systems.storage import guessing_attack

__all__ = ["RULES", "dictionary_attack", "mangle"]

_LEET = str.maketrans("aeiost", "431057")

_TRANSFORMS: dict[str, Callable[[str], Iterable[str]]] = {
    "identity": lambda w: (w,),
    "capitalize": lambda w: (w.capitalize(),),
    "upper": lambda w: (w.upper(),),
    "reverse": lambda w: (w[::-1],),
    "double": lambda w: (w + w,),
    "leet": lambda w: (w.translate(_LEET),),
    "append_digit": lambda w: tuple(w + str(d) for d in range(10)),
}

RULES = tuple(_TRANSFORMS)
"""Mangling rules in the order Klein's cheapest-first strategy tries them."""


def mangle(words: Iterable[str], rules: Sequence[str]) -> tuple[str, ...]:
    """Apply each rule to every word, rule by rule, dropping repeated guesses.

    Rule-major order tries the whole dictionary under the cheapest rule before
    moving on, so the most likely guesses come first.

    Parameters
    ----------
    words : iterable of str
        The dictionary.
    rules : sequence of str
        Names from :data:`RULES`.

    Returns
    -------
    tuple of str
        The guesses, in order, each once.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.mangle(["kabo"], ["identity", "reverse", "leet"])
    ('kabo', 'obak', 'k4b0')
    """
    for rule in rules:
        if rule not in _TRANSFORMS:
            raise ValueError(f"rules must be names from {RULES}")
    words = tuple(words)
    for word in words:
        if type(word) is not str:
            raise TypeError("words must be strings")
    guesses: dict[str, None] = {}
    for rule in rules:
        for word in words:
            guesses.update(dict.fromkeys(_TRANSFORMS[rule](word)))
    return tuple(guesses)


def dictionary_attack(
    file: PasswordFile, words: Iterable[str], rules: Sequence[str] = RULES
) -> CrackResult:
    """Run a mangled dictionary against a password file.

    Parameters
    ----------
    file : PasswordFile
        The stolen records.
    words : iterable of str
        The dictionary.
    rules : sequence of str, optional
        Names from :data:`RULES`; all of them by default.

    Returns
    -------
    CrackResult
        The outcome of :func:`~cybersecuritykit.auth.systems.storage.guessing_attack`
        on :func:`mangle`'s guesses.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> file = auth.password_file({"alice": "Kabo", "bob": "obak"}, salt_bits=12)
    >>> auth.dictionary_attack(file, ["kabo"]).fraction
    1.0
    """
    return guessing_attack(file, mangle(words, rules))
