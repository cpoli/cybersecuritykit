"""The BAN logic of authentication (Burrows, Abadi and Needham, 1989).

BAN reasons about what each principal may *believe* after a protocol run.
A protocol is first idealized into formulas (who sees which encrypted
message), then a few rules are applied until nothing new follows:

- *message meaning*: if P believes :math:`P \\overset{K}{\\leftrightarrow} Q`
  and P sees :math:`\\{X\\}_K`, then P believes Q once said X;
- *nonce verification*: if P believes X is fresh and Q said X, then P
  believes Q believes X;
- *jurisdiction*: if P believes Q controls X and Q believes X, then P
  believes X;
- *decomposition*: P sees the parts of what it sees and can decrypt, and
  beliefs about a conjunction hold for each part.

A goal that does not follow points at a missing assumption: the classic
case is the unstamped Needham-Schroeder ticket, where nothing makes the
responder believe the session key is fresh.
"""

from collections.abc import Iterable

from cybersecuritykit.protocols.core.base import BANFormula, BANResult

__all__: list[str] = [
    "ban_analyze",
    "ban_and",
    "ban_believes",
    "ban_controls",
    "ban_encrypted",
    "ban_fresh",
    "ban_key",
    "ban_said",
    "ban_sees",
]

Statement = BANFormula | str


def _principal(name: str) -> str:
    if not isinstance(name, str) or not name:
        raise ValueError("a principal is a non-empty name")
    return name


def _statement(x: Statement) -> Statement:
    if not isinstance(x, (BANFormula, str)):
        raise TypeError(f"a BAN statement is a formula or a name, not {type(x).__name__}")
    return x


def ban_believes(p: str, x: Statement) -> BANFormula:
    """P believes X: :math:`P \\mid\\equiv X`."""
    return BANFormula("believes", (_principal(p), _statement(x)))


def ban_sees(p: str, x: Statement) -> BANFormula:
    """P sees X: someone sent P a message containing X."""
    return BANFormula("sees", (_principal(p), _statement(x)))


def ban_said(p: str, x: Statement) -> BANFormula:
    """P once said X: :math:`P \\mid\\sim X`."""
    return BANFormula("said", (_principal(p), _statement(x)))


def ban_controls(p: str, x: Statement) -> BANFormula:
    """P has jurisdiction over X: :math:`P \\Rightarrow X`."""
    return BANFormula("controls", (_principal(p), _statement(x)))


def ban_fresh(x: Statement) -> BANFormula:
    """X is fresh, :math:`\\#(X)`: it was not sent before this run."""
    return BANFormula("fresh", (_statement(x),))


def ban_key(p: str, q: str, k: str) -> BANFormula:
    """K is a good shared key between P and Q."""
    return BANFormula("key", (_principal(p), _principal(q), _principal(k)))


def ban_encrypted(x: Statement, k: str) -> BANFormula:
    """X encrypted under K: :math:`\\{X\\}_K`."""
    return BANFormula("encrypted", (_statement(x), _principal(k)))


def ban_and(*parts: Statement) -> BANFormula:
    """The conjunction (or concatenation) of two or more statements."""
    if len(parts) < 2:
        raise ValueError("a conjunction needs at least two parts")
    return BANFormula("and", tuple(_statement(x) for x in parts))


def _parts(x: Statement) -> tuple[Statement, ...]:
    if isinstance(x, BANFormula) and x.operator == "and":
        return x.arguments
    return ()


def _is(x: Statement, operator: str) -> bool:
    return isinstance(x, BANFormula) and x.operator == operator


def _is_fresh(p: str, x: Statement, known: frozenset[BANFormula]) -> bool:
    # A conjunction is fresh if any part is (the BAN freshness rule).
    return ban_believes(p, ban_fresh(x)) in known or any(_is_fresh(p, y, known) for y in _parts(x))


def _shared_keys(p: str, known: frozenset[BANFormula]) -> dict[str, str]:
    # Keys K that P believes it shares, mapped to the other principal.
    keys: dict[str, str] = {}
    for belief in known:
        shared = belief.arguments[-1]
        if belief.operator == "believes" and belief.arguments[0] == p and _is(shared, "key"):
            a, b, k = (str(y) for y in shared.arguments)  # type: ignore[union-attr]
            keys[k] = b if a == p else a
    return keys


def _consequences(f: BANFormula, known: frozenset[BANFormula]) -> set[BANFormula]:
    p, x = str(f.arguments[0]), f.arguments[-1]
    out: set[BANFormula] = set()
    if f.operator == "sees":
        out.update(ban_sees(p, y) for y in _parts(x))
        if isinstance(x, BANFormula) and x.operator == "encrypted":
            body, k = x.arguments
            other = _shared_keys(p, known).get(str(k))
            if other is not None:
                out.update((ban_believes(p, ban_said(other, body)), ban_sees(p, body)))
        return out
    # Otherwise f is a belief: split conjunctions, then nonce verification and jurisdiction.
    out.update(ban_believes(p, y) for y in _parts(x))
    if isinstance(x, BANFormula) and x.operator in ("said", "believes"):
        q, y = str(x.arguments[0]), x.arguments[1]
        wrap = ban_said if x.operator == "said" else ban_believes
        out.update(ban_believes(p, wrap(q, z)) for z in _parts(y))
        if x.operator == "said" and _is_fresh(p, y, known):
            out.add(ban_believes(p, ban_believes(q, y)))
        if x.operator == "believes" and ban_believes(p, ban_controls(q, y)) in known:
            out.add(ban_believes(p, y))
    return out


def ban_analyze(
    assumptions: Iterable[BANFormula], goals: Iterable[BANFormula]
) -> BANResult:
    """Apply the BAN rules to ``assumptions`` until nothing new follows, then check ``goals``.

    Examples
    --------
    >>> from cybersecuritykit import protocols as p
    >>> session = p.ban_key("A", "B", "Kab")
    >>> assumptions = [
    ...     p.ban_believes("B", p.ban_key("B", "S", "Kbs")),
    ...     p.ban_believes("B", p.ban_controls("S", session)),
    ...     p.ban_believes("B", p.ban_fresh("T")),
    ...     p.ban_sees("B", p.ban_encrypted(p.ban_and("T", session), "Kbs")),
    ... ]
    >>> p.ban_analyze(assumptions, [p.ban_believes("B", session)]).achieved
    (True,)

    References
    ----------
    M. Burrows, M. Abadi and R. Needham, "A logic of authentication",
    Proceedings of the Royal Society of London A 426, 1989, pp. 233-271.
    """
    known = frozenset(assumptions)
    for f in known:
        if not isinstance(f, BANFormula):
            raise TypeError(f"assumptions must be BAN formulas, not {type(f).__name__}")
    targets = tuple(goals)
    rounds = 0
    while True:
        rounds += 1
        new: set[BANFormula] = set()
        for f in known:
            if f.operator in ("sees", "believes"):
                new |= _consequences(f, known)
        if new <= known:
            break
        known = known | new
    return BANResult(known, targets, tuple(g in known for g in targets), rounds)
