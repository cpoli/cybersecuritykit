"""Clark and Wilson's commercial integrity model (1987).

D. D. Clark and D. R. Wilson, "A comparison of commercial and military
computer security policies", *1987 IEEE Symposium on Security and Privacy*,
184-194 (1987), doi:10.1109/SP.1987.10001. Commercial integrity is not about
levels but about *well-formed transactions* and *separation of duty*.
Constrained data items (CDIs) change only through transformation procedures
(TPs) certified to take valid states to valid states (rule C2); a user may
run a TP only on the CDIs the triple relation allows (rule E2); an
integrity verification procedure (IVP) checks the state; every run is
logged (rule C4). Here the CDIs are ledger balances and the IVP checks that
money is neither created nor destroyed and no balance is negative.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import (
    ClarkWilsonDecision,
    ClarkWilsonPolicy,
    ClarkWilsonRun,
)
from cybersecuritykit.access.utils.checks import label, labels

__all__ = [
    "clark_wilson_check",
    "clark_wilson_policy",
    "clark_wilson_run",
    "separation_of_duty_violations",
]

_PROCEDURES = ("transfer", "tamper")


def clark_wilson_policy(
    certified: Mapping[str, Iterable[str]],
    authorized: Iterable[tuple[str, str, Iterable[str]]],
) -> ClarkWilsonPolicy:
    """The certification relation and the authorized ``(user, tp, cdis)`` triples.

    Raises
    ------
    ValueError
        A triple names an item its procedure is not certified for.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.clark_wilson_policy({"transfer": {"a", "b"}}, [("clerk", "transfer", {"a"})])
    >>> sorted(p.certified)
    [('transfer', 'a'), ('transfer', 'b')]
    """
    pairs = frozenset(
        (label(tp, "tp"), cdi) for tp, cdis in certified.items() for cdi in labels(cdis, "cdi")
    )
    triples = set()
    for user, tp, cdis in authorized:
        items = labels(cdis, "cdi")
        stray = sorted(c for c in items if (tp, c) not in pairs)
        if stray:
            raise ValueError(f"{tp} is not certified for {stray}")
        triples.add((label(user, "user"), tp, items))
    return ClarkWilsonPolicy(certified=pairs, authorized=frozenset(triples))


def clark_wilson_check(
    policy: ClarkWilsonPolicy, user: str, tp: str, cdis: Iterable[str]
) -> ClarkWilsonDecision:
    """Whether ``user`` may run ``tp`` on ``cdis``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.clark_wilson_policy({"transfer": {"a"}}, [("clerk", "transfer", {"a"})])
    >>> access.clark_wilson_check(p, "auditor", "transfer", {"a"}).reason
    'unauthorized'
    """
    items = labels(cdis, "cdi")
    if any((tp, c) not in policy.certified for c in items) or not items:
        return ClarkWilsonDecision(False, "uncertified", user, tp)
    if not any(u == user and t == tp and items <= c for u, t, c in policy.authorized):
        return ClarkWilsonDecision(False, "unauthorized", user, tp)
    return ClarkWilsonDecision(True, "ok", user, tp)


def separation_of_duty_violations(policy: ClarkWilsonPolicy, tps: Sequence[str]) -> tuple[str, ...]:
    """Users authorized for every procedure in ``tps``, which should be split.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.clark_wilson_policy(
    ...     {"pay": {"a"}, "approve": {"a"}},
    ...     [("clerk", "pay", {"a"}), ("clerk", "approve", {"a"})])
    >>> access.separation_of_duty_violations(p, ["pay", "approve"])
    ('clerk',)
    """
    duties = labels(tps, "tp")
    users = {u for u, _, _ in policy.authorized}
    return tuple(
        sorted(u for u in users if duties <= {t for v, t, _ in policy.authorized if v == u})
    )


def clark_wilson_run(
    policy: ClarkWilsonPolicy,
    balances: Mapping[str, int],
    requests: Sequence[tuple[str, str, Sequence[str], int]],
) -> ClarkWilsonRun:
    """Run ``(user, tp, cdis, amount)`` requests against a ledger of ``balances``.

    ``"transfer"`` moves ``amount`` from ``cdis[0]`` to ``cdis[1]`` and
    refuses an overdraft; ``"tamper"`` sets ``cdis[0]`` to ``amount``, the
    kind of procedure that should never be certified. After every request
    the IVP checks the total and the signs.

    Raises
    ------
    ValueError
        An unknown item, a negative amount, or an allowed procedure with no
        implementation here.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.clark_wilson_policy(
    ...     {"transfer": {"a", "b"}}, [("clerk", "transfer", {"a", "b"})])
    >>> run = access.clark_wilson_run(p, {"a": 5, "b": 0}, [("clerk", "transfer", ("a", "b"), 2)])
    >>> dict(run.state), run.valid
    ({'a': 3, 'b': 2}, (True,))
    """
    state = {label(k, "cdi"): v for k, v in balances.items()}
    for v in state.values():
        _validation.integer(v, "balance")
    total = sum(state.values())
    log, valid = [], []
    for user, tp, cdis, amount in requests:
        _validation.integer(amount, "amount")
        for c in cdis:
            if c not in state:
                raise ValueError(f"unknown item {c!r}")
        decision = clark_wilson_check(policy, user, tp, cdis)
        if decision.allowed:
            if tp not in _PROCEDURES:
                raise ValueError(f"{tp} has no implementation here; use one of {_PROCEDURES}")
            if tp == "tamper":
                state[cdis[0]] = amount
            elif state[cdis[0]] >= amount:
                state[cdis[0]] -= amount
                state[cdis[1]] += amount
        log.append(decision)
        valid.append(sum(state.values()) == total and min(state.values()) >= 0)
    return ClarkWilsonRun(MappingProxyType(dict(state)), tuple(log), tuple(valid))
