"""Role-based access control (Ferraiolo and Kuhn 1992; Sandhu et al. 1996).

D. F. Ferraiolo and D. R. Kuhn, "Role-based access controls", *15th National
Computer Security Conference*, 554-563 (1992); R. S. Sandhu, E. J. Coyne,
H. L. Feinstein and C. E. Youman, "Role-based access control models", *IEEE
Computer* 29(2), 38-47 (1996), doi:10.1109/2.485845. Permissions attach to
roles, which mirror job functions, and users are assigned roles: an
organization with :math:`U` users and :math:`P` permissions administers
:math:`|UA| + |PA|` assignments instead of up to :math:`U P` matrix cells.
RBAC96 adds a role hierarchy (a senior role inherits its juniors'
permissions), sessions that activate a subset of a user's roles, and
separation of duty, either static (on assignment) or dynamic (on activation).
"""

from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import AccessMatrix, RBACPolicy, RBACSize
from cybersecuritykit.access.systems.matrix import access_matrix
from cybersecuritykit.access.utils.checks import label, labels

__all__ = [
    "rbac_check",
    "rbac_permissions",
    "rbac_policy",
    "rbac_roles",
    "rbac_size",
    "rbac_to_matrix",
]


def _pair(value: object, what: str) -> tuple[str, str]:
    if not isinstance(value, tuple) or len(value) != 2:
        raise ValueError(f"{what} must be a pair, not {value!r}")
    return label(value[0], what), label(value[1], what)


def _constraints(
    constraints: Iterable[tuple[Iterable[str], int]],
) -> tuple[tuple[frozenset[str], int], ...]:
    out = []
    for roles, n in constraints:
        group = labels(roles, "role")
        _validation.integer(n, "n", minimum=2)
        out.append((group, n))
    return tuple(out)


def _closure(hierarchy: frozenset[tuple[str, str]], roles: Iterable[str]) -> frozenset[str]:
    found = set(roles)
    stack = list(found)
    while stack:
        senior = stack.pop()
        for s, j in hierarchy:
            if s == senior and j not in found:
                found.add(j)
                stack.append(j)
    return frozenset(found)


def _violated(constraints: tuple[tuple[frozenset[str], int], ...], roles: frozenset[str]) -> bool:
    return any(len(group & roles) >= n for group, n in constraints)


def rbac_policy(
    user_roles: Iterable[tuple[str, str]],
    role_permissions: Iterable[tuple[str, tuple[str, str]]],
    hierarchy: Iterable[tuple[str, str]] = (),
    ssd: Iterable[tuple[Iterable[str], int]] = (),
    dsd: Iterable[tuple[Iterable[str], int]] = (),
) -> RBACPolicy:
    """Build an RBAC96 policy.

    Parameters
    ----------
    user_roles : iterable of tuple
        ``(user, role)`` assignments.
    role_permissions : iterable of tuple
        ``(role, (object, right))`` assignments.
    hierarchy : iterable of tuple, optional
        ``(senior, junior)`` pairs.
    ssd, dsd : iterable of tuple, optional
        ``(roles, n)`` constraints.
        Separation-of-duty limits: no user holds (``ssd``) or activates
        (``dsd``) ``n`` or more of ``roles``; ``n`` is at least 2.

    Raises
    ------
    ValueError
        A malformed pair, a cyclic hierarchy, or an assignment that breaks
        static separation of duty.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.rbac_policy([("ann", "nurse")], [("nurse", ("chart", "read"))])
    >>> access.rbac_check(p, "ann", "chart", "read")
    True
    """
    ua = frozenset(_pair(p, "user-role assignment") for p in user_roles)
    pa = set()
    for item in role_permissions:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError(f"role-permission assignment must be a pair, not {item!r}")
        pa.add((label(item[0], "role"), _pair(item[1], "permission")))
    rh = frozenset(_pair(p, "hierarchy edge") for p in hierarchy)
    for senior, _ in rh:
        if senior in _closure(rh, {j for s, j in rh if s == senior}):
            raise ValueError(f"role hierarchy has a cycle through {senior!r}")
    static, dynamic = _constraints(ssd), _constraints(dsd)
    for user in sorted({u for u, _ in ua}):
        if _violated(static, _closure(rh, {r for u, r in ua if u == user})):
            raise ValueError(f"{user!r} breaks static separation of duty")
    return RBACPolicy(ua, frozenset(pa), rh, static, dynamic)


def rbac_roles(policy: RBACPolicy, user: str) -> frozenset[str]:
    """The roles ``user`` holds, directly or through the hierarchy.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.rbac_policy([("ann", "doctor")], [], hierarchy=[("doctor", "nurse")])
    >>> sorted(access.rbac_roles(p, "ann"))
    ['doctor', 'nurse']
    """
    return _closure(policy.hierarchy, {r for u, r in policy.user_roles if u == user})


def rbac_permissions(
    policy: RBACPolicy, user: str, session: Iterable[str] | None = None
) -> frozenset[tuple[str, str]]:
    """The ``(object, right)`` pairs ``user`` may exercise.

    With ``session``, only those roles (and their juniors) are active.

    Raises
    ------
    ValueError
        The session activates a role the user does not hold, or breaks
        dynamic separation of duty.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.rbac_policy([("ann", "nurse")], [("nurse", ("chart", "read"))])
    >>> sorted(access.rbac_permissions(p, "ann"))
    [('chart', 'read')]
    """
    held = rbac_roles(policy, user)
    if session is None:
        active = held
    else:
        chosen = labels(session, "role")
        stray = sorted(chosen - held)
        if stray:
            raise ValueError(f"{user!r} is not authorized for roles {stray}")
        active = _closure(policy.hierarchy, chosen)
        if _violated(policy.dsd, active):
            raise ValueError(f"session breaks dynamic separation of duty for {user!r}")
    return frozenset(perm for role, perm in policy.role_permissions if role in active)


def rbac_check(
    policy: RBACPolicy,
    user: str,
    obj: str,
    right: str,
    session: Iterable[str] | None = None,
) -> bool:
    """Whether ``user`` (in ``session``, if given) may exercise ``right`` on ``obj``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.rbac_policy([("ann", "nurse")], [("nurse", ("chart", "read"))])
    >>> access.rbac_check(p, "ann", "chart", "write")
    False
    """
    return (obj, right) in rbac_permissions(policy, user, session)


def rbac_to_matrix(policy: RBACPolicy) -> AccessMatrix:
    """Flatten the policy to the Lampson matrix it grants.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.rbac_policy([("ann", "nurse")], [("nurse", ("chart", "read"))])
    >>> sorted(access.rbac_to_matrix(p).rights("ann", "chart"))
    ['read']
    """
    cells: dict[tuple[str, str], set[str]] = {}
    users = sorted({u for u, _ in policy.user_roles})
    for user in users:
        for obj, right in rbac_permissions(policy, user):
            cells.setdefault((user, obj), set()).add(right)
    return access_matrix(cells, subjects=users)


def rbac_size(policy: RBACPolicy) -> RBACSize:
    """Count the assignments an administrator maintains, against the matrix.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> p = access.rbac_policy(
    ...     [("ann", "staff"), ("bob", "staff")], [("staff", ("door", "open"))])
    >>> access.rbac_size(p).matrix_entries
    2
    """
    entries = sum(len(rbac_permissions(policy, u)) for u in {u for u, _ in policy.user_roles})
    return RBACSize(
        user_roles=len(policy.user_roles),
        role_permissions=len(policy.role_permissions),
        hierarchy=len(policy.hierarchy),
        matrix_entries=entries,
    )
