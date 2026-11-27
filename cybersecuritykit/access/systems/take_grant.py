"""The take-grant protection model and its linear-time sharing theorem (1976).

A. K. Jones, R. J. Lipton and L. Snyder, "A linear time algorithm for
deciding security", *17th Annual Symposium on Foundations of Computer
Science*, 33-41 (1976), doi:10.1109/SFCS.1976.1; R. J. Lipton and L. Snyder,
"A linear time algorithm for deciding subject security", *Journal of the
ACM* 24(3), 455-464 (1977). Where HRU safety is undecidable, take-grant
restricts the commands to four graph rewriting rules, and safety becomes a
graph property. A subject :math:`x` with a take edge to :math:`y` copies any
edge out of :math:`y`; a subject with a grant edge to :math:`y` copies any of
its own edges to :math:`y`; a subject may create a vertex it holds take and
grant over. In a graph of subjects only, :math:`x` can obtain :math:`\\alpha`
over :math:`y` exactly when some subject holding :math:`\\alpha` over
:math:`y` is in the same *island*: connected to :math:`x` by take or grant
edges in either direction.
"""

from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import TakeGrantGraph, TakeGrantResult, TakeGrantStep
from cybersecuritykit.access.utils.checks import label, labels

__all__ = [
    "take_grant_can_share",
    "take_grant_graph",
    "take_grant_islands",
    "take_grant_share",
]

TAKE, GRANT = "t", "g"

_Edge = tuple[str, str, str]
_Origin = tuple[str, str, str, tuple[_Edge, ...]]


def take_grant_graph(
    subjects: Iterable[str], objects: Iterable[str], edges: Iterable[tuple[str, str, str]]
) -> TakeGrantGraph:
    """A protection graph with ``(source, target, right)`` edges.

    Raises
    ------
    ValueError
        A vertex that is both a subject and an object, an edge to an unknown
        vertex, a self-loop, or an edge that is not a triple.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> g = access.take_grant_graph({"x", "y"}, {"f"}, [("x", "y", "t"), ("y", "f", "r")])
    >>> sorted(g.edges)
    [('x', 'y', 't'), ('y', 'f', 'r')]
    """
    subs, objs = labels(subjects, "subject"), labels(objects, "object")
    if subs & objs:
        raise ValueError(f"{sorted(subs & objs)} cannot be both subjects and objects")
    vertices = subs | objs
    found = set()
    for e in edges:
        if len(e) != 3:
            raise ValueError("edges must be (source, target, right) triples")
        a, b, r = (label(v, "edge field") for v in e)
        for v in (a, b):
            if v not in vertices:
                raise ValueError(f"{v} is not a vertex of the graph")
        if a == b:
            raise ValueError("take-grant graphs have no self-loops")
        found.add((a, b, r))
    return TakeGrantGraph(subjects=subs, objects=objs, edges=frozenset(found))


def take_grant_share(
    graph: TakeGrantGraph, right: str, x: str, y: str, creates: int = 1
) -> TakeGrantResult:
    """Whether subject ``x`` can acquire ``right`` over ``y`` by the rules.

    Every subject first creates ``creates`` fresh objects, named
    ``"x+1"`` and so on, holding take and grant over each (a create step's
    edge carries the right ``"tg"``). The take and grant rules then run to a
    fixed point; they only ever add edges, so it is reached. The remove rule
    never helps sharing and is not applied.

    Returns
    -------
    TakeGrantResult
        With the derivation of the ``(x, y, right)`` edge, if any.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> g = access.take_grant_graph({"x", "y"}, {"f"}, [("x", "y", "t"), ("y", "f", "r")])
    >>> [step.rule for step in access.take_grant_share(g, "r", "x", "f").derivation]
    ['take']
    """
    label(right, "right")
    _validation.integer(creates, "creates")
    _endpoints(graph, x, y)
    origin: dict[_Edge, _Origin | None] = dict.fromkeys(graph.edges)
    subjects = sorted(graph.subjects)
    for s in subjects:
        for i in range(1, creates + 1):
            v = f"{s}+{i}"
            for r in (TAKE, GRANT):
                origin[(s, v, r)] = ("create", s, v, ())
    applications = 0
    changed = True
    while changed:
        changed = False
        for edge in sorted(e for e in origin if e[0] in graph.subjects and e[2] in (TAKE, GRANT)):
            actor, via, kind = edge
            for other in sorted(origin):
                if kind == TAKE and other[0] == via and other[1] != actor:
                    new, parents = (actor, other[1], other[2]), (edge, other)
                elif kind == GRANT and other[0] == actor and other[1] != via:
                    new, parents = (via, other[1], other[2]), (edge, other)
                else:
                    continue
                if new not in origin:
                    origin[new] = ("take" if kind == TAKE else "grant", actor, via, parents)
                    applications += 1
                    changed = True
    target = (x, y, right)
    if target not in origin:
        return TakeGrantResult(False, (), applications, 0)
    steps: list[TakeGrantStep] = []
    seen: set[tuple[str, str, str]] = set()
    _derive(target, origin, steps, seen)
    created = sum(step.rule == "create" for step in steps)
    return TakeGrantResult(True, tuple(steps), applications, created)


def take_grant_islands(graph: TakeGrantGraph) -> tuple[frozenset[str], ...]:
    """Maximal groups of subjects joined by take or grant edges in either direction.

    Sorted by their smallest member.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> g = access.take_grant_graph({"a", "b", "c"}, set(), [("a", "b", "g")])
    >>> [sorted(i) for i in access.take_grant_islands(g)]
    [['a', 'b'], ['c']]
    """
    parent = {s: s for s in graph.subjects}

    def find(v: str) -> str:
        while parent[v] != v:
            v = parent[v]
        return v

    for a, b, r in graph.edges:
        if r in (TAKE, GRANT) and a in parent and b in parent:
            parent[find(a)] = find(b)
    groups: dict[str, set[str]] = {}
    for s in graph.subjects:
        groups.setdefault(find(s), set()).add(s)
    return tuple(sorted((frozenset(g) for g in groups.values()), key=min))


def take_grant_can_share(graph: TakeGrantGraph, right: str, x: str, y: str) -> bool:
    """The Jones-Lipton-Snyder theorem for graphs of subjects only.

    ``x`` can acquire ``right`` over ``y`` exactly when some subject in
    ``x``'s island already holds it.

    Raises
    ------
    ValueError
        The graph has objects, where the theorem needs bridges and spans.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> g = access.take_grant_graph({"a", "b", "c"}, set(), [("b", "a", "g"), ("b", "c", "r")])
    >>> access.take_grant_can_share(g, "r", "a", "c")
    True
    """
    label(right, "right")
    _endpoints(graph, x, y)
    if graph.objects:
        raise ValueError("the island theorem applies to graphs without objects")
    island = next(i for i in take_grant_islands(graph) if x in i)
    return any((s, y, right) in graph.edges for s in island)


def _endpoints(graph: TakeGrantGraph, x: str, y: str) -> None:
    if x not in graph.subjects:
        raise ValueError(f"{x} must be a subject of the graph")
    if y not in graph.subjects | graph.objects:
        raise ValueError(f"{y} is not a vertex of the graph")
    if x == y:
        raise ValueError("x and y must differ")


def _derive(
    edge: _Edge,
    origin: dict[_Edge, _Origin | None],
    steps: list[TakeGrantStep],
    seen: set[_Edge],
) -> None:
    how = origin[edge]
    if how is None:
        return
    rule, actor, via, parents = how
    key = (rule, actor, via) if rule == "create" else edge
    if key in seen:
        return
    seen.add(key)
    for p in parents:
        _derive(p, origin, steps, seen)
    shown = (actor, via, "tg") if rule == "create" else edge
    steps.append(TakeGrantStep(rule=rule, actor=actor, via=via, edge=shown))
