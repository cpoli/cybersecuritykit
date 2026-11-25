"""Bayesian attack graphs (Poolsappasit, Dewri and Ray, 2012).

N. Poolsappasit, R. Dewri and I. Ray, "Dynamic security risk management using
Bayesian attack graphs", *IEEE Transactions on Dependable and Secure
Computing* 9(1), 61-74, 2012. Each node of an attack graph is an attacker
state that holds with some probability; an AND node needs every parent state
and all their exploits to succeed, an OR node any one of them. The graph is a
Bayesian network, so the defender gets both the unconditional risk of each
state and, once an intrusion detector reports some states, the posterior risk
of the others. Here inference is exact enumeration over the joint states, so
graphs are limited to :data:`MAX_NODES` nodes; the paper's cost-benefit
optimization of controls is left out.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Mapping, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.risk.core.base import BAGNode, BAGResult

__all__ = ["bayesian_attack_graph"]

MAX_NODES = 20
"""int: Largest number of nodes (roots included) whose joint states are enumerated."""


def _order(nodes: Sequence[BAGNode], roots: Mapping[str, float]) -> list[BAGNode]:
    by_name: dict[str, BAGNode] = {}
    for node in nodes:
        if not isinstance(node, BAGNode):
            raise TypeError("nodes must be BAGNode instances")
        if node.name in by_name or node.name in roots:
            raise ValueError(f"node {node.name!r} is defined twice")
        by_name[node.name] = node
    order: list[BAGNode] = []
    done = set(roots)
    pending = list(by_name.values())
    while pending:
        ready = [n for n in pending if set(n.parents) <= done]
        if not ready:
            missing = sorted(set().union(*(n.parents for n in pending)) - done - set(by_name))
            raise ValueError(f"unknown parents {missing} or a cycle among the nodes")
        for node in ready:
            order.append(node)
            done.add(node.name)
            pending.remove(node)
    return order


def bayesian_attack_graph(
    nodes: Sequence[BAGNode],
    priors: Mapping[str, float],
    evidence: Mapping[str, bool] | None = None,
) -> BAGResult:
    """Compute unconditional and posterior probabilities of the states in a Bayesian attack graph.

    Parameters
    ----------
    nodes : sequence of BAGNode
        The non-root states; they must form an acyclic graph over the roots.
    priors : mapping of str to float
        The root states (the attacker's starting points) and their probabilities.
    evidence : mapping of str to bool, optional
        Observed states.

    Returns
    -------
    BAGResult
        Unconditional and posterior probability of every state.

    Raises
    ------
    ValueError
        A parent is unknown, the graph has a cycle or too many nodes, or the
        evidence is impossible.

    Examples
    --------
    >>> from cybersecuritykit import risk
    >>> shell = risk.BAGNode("shell", "or", {"phish": 1.0, "vpn bug": 1.0})
    >>> risk.bayesian_attack_graph([shell], {"phish": 0.5, "vpn bug": 0.5}).unconditional["shell"]
    0.75
    """
    if not priors:
        raise ValueError("at least one root state is needed")
    for name, p in priors.items():
        _validation.probability(p, f"prior of {name!r}")
    order = _order(nodes, priors)
    for node in order:
        for parent, p in node.parents.items():
            _validation.probability(p, f"edge {parent!r} -> {node.name!r}")
    names = [*priors, *(n.name for n in order)]
    if len(names) > MAX_NODES:
        raise ValueError(f"at most {MAX_NODES} nodes can be enumerated")
    seen = dict(evidence or {})
    if set(seen) - set(names):
        raise ValueError(f"evidence names unknown states: {sorted(set(seen) - set(names))}")
    roots = list(priors)
    marginal = dict.fromkeys(names, 0.0)
    conditional = dict.fromkeys(names, 0.0)
    evidence_mass = 0.0
    for bits in itertools.product((False, True), repeat=len(roots)):
        root_weight = math.prod(
            priors[r] if on else 1 - priors[r] for r, on in zip(roots, bits, strict=True)
        )
        # Non-root states are enumerated too, weighting each by its conditional probability.
        for inner in itertools.product((False, True), repeat=len(order)):
            state = dict(zip(roots, bits, strict=True))
            weight = root_weight
            for node, on in zip(order, inner, strict=True):
                live = [p for parent, p in node.parents.items() if state[parent]]
                if node.kind == "and":
                    chance = math.prod(live) if len(live) == len(node.parents) else 0.0
                else:
                    chance = 1 - math.prod(1 - p for p in live)
                weight *= chance if on else 1 - chance
                state[node.name] = on
            if weight == 0:
                continue
            for name in names:
                if state[name]:
                    marginal[name] += weight
            if all(state[k] == v for k, v in seen.items()):
                evidence_mass += weight
                for name in names:
                    if state[name]:
                        conditional[name] += weight
    if evidence_mass == 0:
        raise ValueError("the evidence has probability zero")
    posterior = {name: conditional[name] / evidence_mass for name in names}
    return BAGResult(marginal, posterior, seen)
