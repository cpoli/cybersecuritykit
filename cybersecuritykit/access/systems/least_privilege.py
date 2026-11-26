"""Saltzer and Schroeder's design principles, as a least-privilege audit (1975).

J. H. Saltzer and M. D. Schroeder, "The protection of information in
computer systems", *Proceedings of the IEEE* 63(9), 1278-1308 (1975). Of
their eight principles, two are measurable on a protection state: *least
privilege* (every program operates with the fewest rights the job needs)
and *fail-safe defaults* (access is denied unless explicitly granted). The
audit compares the rights a matrix grants with the rights a workload uses:
the difference is excess privilege, and the refused requests show the
default at work.
"""

from collections.abc import Sequence

from cybersecuritykit.access.core.base import AccessMatrix, AccessRequest, PrivilegeAudit
from cybersecuritykit.access.systems.matrix import access_matrix, matrix_allows
from cybersecuritykit.access.utils.checks import request

__all__ = ["least_privilege_audit", "least_privilege_matrix"]


def least_privilege_audit(
    matrix: AccessMatrix, workload: Sequence[AccessRequest]
) -> PrivilegeAudit:
    """Compare what ``matrix`` grants with what ``workload`` uses.

    Parameters
    ----------
    matrix : AccessMatrix
    workload : sequence of AccessRequest
        The requests a job makes; the request path is ignored.

    Returns
    -------
    PrivilegeAudit

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("backup", "home"): {"read", "write"}})
    >>> audit = access.least_privilege_audit(m, [access.AccessRequest("backup", "home", "read")])
    >>> audit.granted, audit.used
    (2, 1)
    """
    used: set[tuple[str, str, str]] = set()
    denied: list[AccessRequest] = []
    for r in workload:
        request(r)
        if matrix_allows(matrix, r.subject, r.obj, r.right):
            used.add((r.subject, r.obj, r.right))
        else:
            denied.append(r)
    excess = {
        (s, o): rights - {right for (us, uo, right) in used if (us, uo) == (s, o)}
        for (s, o), rights in matrix.cells.items()
    }
    return PrivilegeAudit(
        granted=sum(len(r) for r in matrix.cells.values()),
        used=len(used),
        excess=access_matrix(excess, matrix.subjects, matrix.objects),
        denied=tuple(denied),
    )


def least_privilege_matrix(workload: Sequence[AccessRequest]) -> AccessMatrix:
    """The smallest matrix that lets every request of ``workload`` through.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.least_privilege_matrix([access.AccessRequest("backup", "home", "read")])
    >>> dict(m.cells)
    {('backup', 'home'): frozenset({'read'})}
    """
    cells: dict[tuple[str, str], set[str]] = {}
    for r in workload:
        request(r)
        cells.setdefault((r.subject, r.obj), set()).add(r.right)
    return access_matrix(cells)
