"""Frozen result dataclasses for :mod:`cybersecuritykit.risk`."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

__all__ = [
    "AttackScenario",
    "AttackTreeResult",
    "BasicEvent",
    "FaultTreeResult",
    "Gate",
]

GATE_KINDS = ("and", "or")


def _freeze(result: object, *names: str) -> None:
    """Replace dict fields of a frozen result with read-only views of copies."""
    for name in names:
        object.__setattr__(result, name, MappingProxyType(dict(getattr(result, name))))


@dataclass(frozen=True)
class BasicEvent:
    """A leaf of a fault tree or an attack tree: a component failure or an attacker step.

    Attributes
    ----------
    name : str
        Non-empty label; probabilities and costs are looked up by it.
    """

    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("event name must be a non-empty string")


@dataclass(frozen=True)
class Gate:
    """An AND or OR gate over sub-trees.

    Attributes
    ----------
    kind : str
        ``"and"`` (every child must occur) or ``"or"`` (any child suffices).
    children : tuple of BasicEvent or Gate
        At least one sub-tree; a list is converted to a tuple.
    """

    kind: str
    children: tuple[BasicEvent | Gate, ...]

    def __post_init__(self) -> None:
        if self.kind not in GATE_KINDS:
            raise ValueError(f"gate kind must be one of {GATE_KINDS}")
        children = tuple(self.children)
        if not children or not all(isinstance(c, (BasicEvent, Gate)) for c in children):
            raise ValueError("a gate needs at least one BasicEvent or Gate child")
        object.__setattr__(self, "children", children)


@dataclass(frozen=True)
class FaultTreeResult:
    """Probability of a fault tree's top event.

    Attributes
    ----------
    probability : float
        Exact probability of the top event with independent basic events.
    rare_event_bound : float
        The sum of the cut sets' probabilities, the classical upper bound and
        approximation, capped at 1.
    cut_sets : tuple of frozenset of str
        The minimal cut sets, smallest first.
    events : tuple of str
        The basic events in alphabetical order.
    """

    probability: float
    rare_event_bound: float
    cut_sets: tuple[frozenset[str], ...]
    events: tuple[str, ...]


@dataclass(frozen=True)
class AttackScenario:
    """One way to reach the root of an attack tree: a minimal set of leaves.

    Attributes
    ----------
    leaves : frozenset of str
        The attacker steps, each paid for once.
    cost : float
        The sum of the steps' costs.
    possible : bool
        False if any step is marked impossible.
    """

    leaves: frozenset[str]
    cost: float
    possible: bool


@dataclass(frozen=True)
class AttackTreeResult:
    """The cheapest possible attack in an attack tree.

    Attributes
    ----------
    attack : frozenset of str or None
        Leaves of the cheapest possible scenario, or None if every scenario is impossible.
    cost : float
        Its cost; infinite when there is no possible attack.
    scenarios : tuple of AttackScenario
        Every scenario, cheapest first.
    """

    attack: frozenset[str] | None
    cost: float
    scenarios: tuple[AttackScenario, ...]
