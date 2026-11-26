"""Probabilistic context-free grammars for password guessing (Weir et al., 2009).

M. Weir, S. Aggarwal, B. de Medeiros and B. Glodek, "Password cracking using
probabilistic context-free grammars", *IEEE Symposium on Security and
Privacy 2009*, pp. 391-405. A password is split into runs of letters (L),
digits (D) and symbols (S); the sequence of run labels with their lengths is
its *base structure*. Training counts base structures and the strings filling
each digit and symbol run; guessing emits structure-and-terminal combinations
in decreasing probability with a priority queue and the "pivot" rule, which
generates each combination once. Weir et al. filled letter runs from an
external dictionary; the toy learns them from the training corpus too.
"""

import heapq
import math
from collections import Counter
from collections.abc import Iterable
from itertools import groupby

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import PCFGGuesses, PCFGModel

__all__ = ["pcfg_guesses", "segment", "train_pcfg"]


def _kind(c: str) -> str:
    return "L" if c.isalpha() else "D" if c.isdigit() else "S"


def segment(password: str) -> tuple[tuple[str, str], ...]:
    """Split a password into its letter, digit and symbol runs.

    Parameters
    ----------
    password : str
        A non-empty password.

    Returns
    -------
    tuple of tuple
        ``(label, run)`` string pairs such as ``("L4", "kabo")``.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.segment("Kabo12!")
    (('L4', 'Kabo'), ('D2', '12'), ('S1', '!'))
    """
    if type(password) is not str:
        raise TypeError("password must be a string")
    if not password:
        raise ValueError("password must not be empty")
    runs = ("".join(group) for _, group in groupby(password, _kind))
    return tuple((f"{_kind(run[0])}{len(run)}", run) for run in runs)


def _distribution(counts: Counter[str]) -> tuple[tuple[str, float], ...]:
    total = sum(counts.values())
    return tuple(
        (key, n / total) for key, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    )


def train_pcfg(corpus: Iterable[str]) -> PCFGModel:
    """Learn base-structure and terminal probabilities from a training corpus.

    .. math::

       P(\\text{guess}) = P(\\text{structure}) \\prod_i P(\\text{terminal}_i \\mid \\text{label}_i)

    Parameters
    ----------
    corpus : iterable of str
        Training passwords, at least one.

    Returns
    -------
    PCFGModel
        Structures and, for each run label, its terminals, most probable first.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> model = auth.train_pcfg(["kabo12", "tusi12", "kabo!"])
    >>> model.structures[0][0], model.terminals["D2"]
    (('L4', 'D2'), (('12', 1.0),))
    """
    structures: Counter[tuple[str, ...]] = Counter()
    terminals: dict[str, Counter[str]] = {}
    for password in corpus:
        runs = segment(password)
        structures[tuple(label for label, _ in runs)] += 1
        for label, run in runs:
            terminals.setdefault(label, Counter())[run] += 1
    if not structures:
        raise ValueError("corpus must not be empty")
    total = sum(structures.values())
    ordered = sorted(structures.items(), key=lambda kv: (-kv[1], kv[0]))
    return PCFGModel(
        tuple((structure, n / total) for structure, n in ordered),
        {label: _distribution(counts) for label, counts in terminals.items()},
    )


def pcfg_guesses(model: PCFGModel, limit: int | None = None) -> PCFGGuesses:
    """Generate guesses in decreasing probability.

    The queue starts with every structure filled by its most probable
    terminals. Popping a pre-terminal with index vector :math:`(i_0, \\dots,
    i_k)` and pivot :math:`p` pushes the children that increment one index
    :math:`i_j` with :math:`j \\ge p`, each with pivot :math:`j`; every index
    vector then has exactly one parent.

    Parameters
    ----------
    model : PCFGModel
        A trained grammar.
    limit : int or None, optional
        Stop after this many guesses; all of them by default.

    Returns
    -------
    PCFGGuesses
        The guesses and their probabilities.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> model = auth.train_pcfg(["kabo12", "kabo12", "tusi12", "tusi99"])
    >>> auth.pcfg_guesses(model, limit=3).guesses
    ('kabo12', 'tusi12', 'kabo99')
    """
    if limit is not None:
        _validation.integer(limit, "limit", minimum=1)

    def probability(structure: tuple[str, ...], p: float, indices: tuple[int, ...]) -> float:
        return p * math.prod(
            model.terminals[s][i][1] for s, i in zip(structure, indices, strict=True)
        )

    heap: list[tuple[float, int, int, tuple[int, ...], int]] = []
    for order, (structure, p) in enumerate(model.structures):
        zero = (0,) * len(structure)
        heapq.heappush(heap, (-probability(structure, p, zero), order, 0, zero, 0))
    guesses: list[str] = []
    probabilities: list[float] = []
    while heap and (limit is None or len(guesses) < limit):
        negative, order, _, indices, pivot = heapq.heappop(heap)
        structure, p = model.structures[order]
        guesses.append(
            "".join(model.terminals[s][i][0] for s, i in zip(structure, indices, strict=True))
        )
        probabilities.append(-negative)
        for j in range(pivot, len(structure)):
            if indices[j] + 1 < len(model.terminals[structure[j]]):
                child = indices[:j] + (indices[j] + 1,) + indices[j + 1 :]
                heapq.heappush(
                    heap, (-probability(structure, p, child), order, len(guesses), child, j)
                )
    return PCFGGuesses(tuple(guesses), tuple(probabilities))
