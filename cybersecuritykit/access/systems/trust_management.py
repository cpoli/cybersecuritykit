"""Decentralized trust management: PolicyMaker (Blaze, Feigenbaum and Lacy 1996).

M. Blaze, J. Feigenbaum and J. Lacy, "Decentralized trust management",
*1996 IEEE Symposium on Security and Privacy*, 164-173 (1996),
doi:10.1109/SECPRI.1996.502679. Instead of asking *who* a key belongs to and
then looking the name up in an ACL, ask directly whether a set of keys is
authorized for an action. Local policy and signed credentials are written in
the same language, as assertions "``authorizer`` trusts ``licensees`` for
actions meeting ``conditions``"; a *compliance checker* decides whether the
policy, through a chain of credentials, supports the request. KeyNote and
SPKI/SDSI followed. Here signatures are assumed verified; signing itself
belongs to blockchainkit.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import Assertion, ComplianceResult
from cybersecuritykit.access.utils.checks import label, labels

__all__ = ["POLICY", "assertion", "compliance_check"]

POLICY = "POLICY"
"""The authorizer of the local policy, the root of every chain."""


def assertion(
    authorizer: str,
    licensees: Iterable[str],
    conditions: Mapping[str, Iterable[str]] | None = None,
    threshold: int = 1,
) -> Assertion:
    """An assertion: ``authorizer`` trusts ``threshold`` of ``licensees`` under ``conditions``.

    Raises
    ------
    ValueError
        No licensees, or a threshold outside ``1..len(licensees)``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> a = access.assertion(access.POLICY, ["k1", "k2"], {"action": {"pay"}}, threshold=2)
    >>> a.licensees, a.threshold
    (('k1', 'k2'), 2)
    """
    keys = tuple(sorted(labels(licensees, "licensee")))
    if not keys:
        raise ValueError("an assertion needs at least one licensee")
    _validation.integer(threshold, "threshold", minimum=1)
    if threshold > len(keys):
        raise ValueError(f"threshold {threshold} exceeds the {len(keys)} licensees")
    tests = {label(k, "attribute"): labels(v, "value") for k, v in (conditions or {}).items()}
    return Assertion(label(authorizer, "authorizer"), keys, threshold, MappingProxyType(tests))


def compliance_check(
    assertions: Sequence[Assertion], requesters: Iterable[str], action: Mapping[str, str]
) -> ComplianceResult:
    """Whether the local policy supports ``action`` requested by ``requesters``.

    The requesting keys support the request; an assertion whose conditions
    match ``action`` and whose threshold of licensees support it adds its
    authorizer. Passes repeat until nothing changes.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> chain = [access.assertion(access.POLICY, ["bank"]), access.assertion("bank", ["alice"])]
    >>> access.compliance_check(chain, ["alice"], {"action": "pay"}).complies
    True
    """
    for a in assertions:
        if not isinstance(a, Assertion):
            raise TypeError(f"assertions must be Assertion, not {type(a).__name__}")
    supporters = set(labels(requesters, "requester"))
    used: list[int] = []
    rounds, changed = 0, True
    while changed:
        rounds += 1
        changed = False
        for i, a in enumerate(assertions):
            if i in used or a.authorizer in supporters:
                continue
            matches = all(action.get(k) in v for k, v in a.conditions.items())
            if matches and len(supporters.intersection(a.licensees)) >= a.threshold:
                supporters.add(a.authorizer)
                used.append(i)
                changed = True
    return ComplianceResult(POLICY in supporters, tuple(used), frozenset(supporters), rounds)
