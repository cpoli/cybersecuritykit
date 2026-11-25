"""Attack graphs (Sheyner, Haines, Jha, Lippmann and Wing, 2002).

O. Sheyner, J. Haines, S. Jha, R. Lippmann and J. M. Wing, "Automated
generation and analysis of attack graphs", *IEEE Symposium on Security and
Privacy*, 2002. Exploits on a network are rules with preconditions and
postconditions over facts (access, trust, privileges); a model checker
enumerates every state the attacker can reach, and the smallest sets of
exploits whose removal cuts every path to the goal show what to fix first.
Here the states are fact sets explored breadth first (attacker facts only grow,
as in Ammann et al.'s monotonicity assumption) on simulated ``.test`` hosts,
and the minimal critical sets are found by brute force over small sets.
"""

from __future__ import annotations

import itertools
from collections import deque
from collections.abc import Collection, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import AttackGraph, AttackGraphEdge, Exploit

__all__ = ["attack_graph", "minimal_critical_sets"]

MAX_STATES = 10_000
"""int: Largest number of attack-graph states explored before giving up."""


def _check(exploits: Sequence[Exploit]) -> tuple[Exploit, ...]:
    items = tuple(exploits)
    if not all(isinstance(e, Exploit) for e in items):
        raise TypeError("exploits must be Exploit instances")
    names = [e.name for e in items]
    if len(set(names)) != len(names):
        raise ValueError("exploit names must be distinct")
    return items


def attack_graph(
    initial: Collection[str], exploits: Sequence[Exploit], goal: str
) -> AttackGraph:
    """Enumerate the states an attacker reaches from ``initial`` and the paths to ``goal``.

    An exploit applies in a state when its preconditions hold and it adds at
    least one new fact. States holding the goal are not expanded further.

    Parameters
    ----------
    initial : collection of str
        Facts the attacker starts with.
    exploits : sequence of Exploit
        Exploits with distinct names.
    goal : str
        The fact the attacker wants.

    Returns
    -------
    AttackGraph
        States, edges, goal states and the number of attack paths.

    Raises
    ------
    ValueError
        Exploit names repeat or the graph exceeds :data:`MAX_STATES` states.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> step = risk.Exploit("login", {"access"}, {"user"})
    >>> risk.attack_graph({"access"}, [step], "user").paths
    1
    """
    items = _check(exploits)
    start = frozenset(initial)
    states: list[frozenset[str]] = [start]
    index = {start: 0}
    edges: list[AttackGraphEdge] = []
    queue = deque([0])
    while queue:
        source = queue.popleft()
        state = states[source]
        if goal in state:
            continue
        for exploit in items:
            if exploit.preconditions <= state and not exploit.postconditions <= state:
                target_state = state | exploit.postconditions
                if target_state not in index:
                    if len(states) == MAX_STATES:
                        raise ValueError(f"attack graph exceeds {MAX_STATES} states")
                    index[target_state] = len(states)
                    states.append(target_state)
                    queue.append(index[target_state])
                edges.append(AttackGraphEdge(source, index[target_state], exploit.name))
    goals = tuple(i for i, s in enumerate(states) if goal in s)
    # States only grow, so the graph is acyclic and ordering by size is topological.
    order = sorted(range(len(states)), key=lambda i: len(states[i]))
    outgoing: dict[int, list[int]] = {i: [] for i in range(len(states))}
    for edge in edges:
        outgoing[edge.source].append(edge.target)
    count = dict.fromkeys(range(len(states)), 0)
    for i in reversed(order):
        count[i] = 1 if i in goals else sum(count[t] for t in outgoing[i])
    return AttackGraph(tuple(states), tuple(edges), goals, count[0], bool(goals))


def _reaches(initial: frozenset[str], exploits: Sequence[Exploit], goal: str) -> bool:
    facts = set(initial)
    changed = True
    while changed and goal not in facts:
        changed = False
        for exploit in exploits:
            if exploit.preconditions <= facts and not exploit.postconditions <= facts:
                facts |= exploit.postconditions
                changed = True
    return goal in facts


def minimal_critical_sets(
    initial: Collection[str], exploits: Sequence[Exploit], goal: str, max_size: int = 3
) -> tuple[frozenset[str], ...]:
    """Find the minimal sets of exploits whose removal makes ``goal`` unreachable.

    Parameters
    ----------
    initial : collection of str
        Facts the attacker starts with.
    exploits : sequence of Exploit
        Exploits with distinct names.
    goal : str
        The fact to protect.
    max_size : int, optional
        Largest set size searched (at least 1).

    Returns
    -------
    tuple of frozenset of str
        Exploit names, smallest sets first, ties in alphabetical order; empty
        if the goal is unreachable to begin with.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> steps = [risk.Exploit("a", {"s"}, {"m"}), risk.Exploit("b", {"m"}, {"g"})]
    >>> risk.minimal_critical_sets({"s"}, steps, "g")
    (frozenset({'a'}), frozenset({'b'}))
    """
    items = _check(exploits)
    _validation.integer(max_size, "max_size", 1)
    start = frozenset(initial)
    if not _reaches(start, items, goal):
        return ()
    found: list[frozenset[str]] = []
    names = sorted(e.name for e in items)
    for size in range(1, min(max_size, len(names)) + 1):
        for combo in itertools.combinations(names, size):
            removed = frozenset(combo)
            if any(f <= removed for f in found):
                continue
            if not _reaches(start, [e for e in items if e.name not in removed], goal):
                found.append(removed)
    return tuple(sorted(found, key=lambda s: (len(s), sorted(s))))
