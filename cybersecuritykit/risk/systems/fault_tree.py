"""Fault-tree analysis (Watson, Bell Telephone Laboratories, 1961).

H. A. Watson, *Launch Control Safety Study*, Bell Telephone Laboratories,
1961; C. A. Ericson II, "Fault tree analysis: a history", *Proceedings of the
17th International System Safety Conference*, 1999. A fault tree breaks an
undesired top event into AND and OR gates over basic events. Its minimal cut
sets, found here by the top-down MOCUS expansion (Fussell and Vesely, 1972),
are the smallest sets of basic events that cause the top event; with
independent basic events the top-event probability follows exactly.
"""

from __future__ import annotations

import itertools
from collections.abc import Mapping

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import BasicEvent, FaultTreeResult, Gate

__all__ = ["fault_tree_analysis", "minimal_cut_sets"]

MAX_EVENTS = 20
"""int: Largest number of distinct basic events whose joint states are enumerated exactly."""


def _check_tree(tree: object) -> BasicEvent | Gate:
    if not isinstance(tree, (BasicEvent, Gate)):
        raise TypeError("tree must be a BasicEvent or a Gate")
    return tree


def _expand(node: BasicEvent | Gate) -> set[frozenset[str]]:
    if isinstance(node, BasicEvent):
        return {frozenset({node.name})}
    sets = [_expand(child) for child in node.children]
    if node.kind == "or":
        return set().union(*sets)
    return {frozenset().union(*combo) for combo in itertools.product(*sets)}


def _minimal(sets: set[frozenset[str]]) -> tuple[frozenset[str], ...]:
    keep = [s for s in sets if not any(t < s for t in sets)]
    return tuple(sorted(keep, key=lambda s: (len(s), sorted(s))))


def minimal_cut_sets(tree: BasicEvent | Gate) -> tuple[frozenset[str], ...]:
    """Return the minimal cut sets of a fault tree (or the minimal attacks of an attack tree).

    An OR gate takes the union of its children's cut sets, an AND gate every
    combination of one cut set per child; supersets of another cut set are
    then dropped (absorption).

    Parameters
    ----------
    tree : BasicEvent or Gate
        The top event.

    Returns
    -------
    tuple of frozenset of str
        Minimal cut sets, smallest first, ties in alphabetical order.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> a, b = risk.BasicEvent("A"), risk.BasicEvent("B")
    >>> risk.minimal_cut_sets(risk.Gate("or", (a, risk.Gate("and", (a, b)))))
    (frozenset({'A'}),)
    """
    return _minimal(_expand(_check_tree(tree)))


def _occurs(node: BasicEvent | Gate, state: Mapping[str, bool]) -> bool:
    if isinstance(node, BasicEvent):
        return state[node.name]
    values = (_occurs(child, state) for child in node.children)
    return all(values) if node.kind == "and" else any(values)


def fault_tree_analysis(
    tree: BasicEvent | Gate, probabilities: Mapping[str, float]
) -> FaultTreeResult:
    """Compute the exact top-event probability of a fault tree with independent basic events.

    The joint states of the basic events are enumerated, so an event shared by
    two branches is counted correctly, unlike in a gate-by-gate product.

    Parameters
    ----------
    tree : BasicEvent or Gate
        The top event, with at most :data:`MAX_EVENTS` distinct basic events.
    probabilities : mapping of str to float
        The probability of every basic event.

    Returns
    -------
    FaultTreeResult
        Exact probability, rare-event bound and minimal cut sets.

    Raises
    ------
    ValueError
        A basic event has no probability, or the tree is too large to enumerate.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> a, b = risk.BasicEvent("A"), risk.BasicEvent("B")
    >>> result = risk.fault_tree_analysis(risk.Gate("or", (a, b)), {"A": 0.1, "B": 0.2})
    >>> round(result.probability, 4)
    0.28
    """
    cut_sets = minimal_cut_sets(tree)
    events = tuple(sorted(frozenset().union(*cut_sets)))
    if len(events) > MAX_EVENTS:
        raise ValueError(f"at most {MAX_EVENTS} distinct basic events can be enumerated")
    p: dict[str, float] = {}
    for name in events:
        if name not in probabilities:
            raise ValueError(f"no probability for basic event {name!r}")
        _validation.probability(probabilities[name], f"probability of {name!r}")
        p[name] = probabilities[name]
    total = 0.0
    for bits in itertools.product((False, True), repeat=len(events)):
        state = dict(zip(events, bits, strict=True))
        if _occurs(tree, state):
            weight = 1.0
            for name, on in state.items():
                weight *= p[name] if on else 1 - p[name]
            total += weight
    bound = 0.0
    for cut in cut_sets:
        product = 1.0
        for name in cut:
            product *= p[name]
        bound += product
    return FaultTreeResult(total, min(bound, 1.0), cut_sets, events)
