"""Lampson's access matrix (1971).

B. W. Lampson, "Protection", *Proceedings of the 5th Princeton Conference on
Information Sciences and Systems*, 437-443 (1971); reprinted in *ACM SIGOPS
Operating Systems Review* 8(1), 18-24 (1974). The protection state of a
system is a matrix :math:`A` with a row per subject (domain) and a column per
object; :math:`A[s, o]` lists what :math:`s` may do to :math:`o`. A column
read top to bottom is the object's access control list, a row read left to
right is the subject's capability list. Lampson's rules for changing the
matrix: the owner of :math:`o` may add or remove any right in its column,
and a holder of the *copy flag* ``r*`` may pass ``r`` on to someone else.
"""

from collections.abc import Iterable, Mapping
from types import MappingProxyType

from cybersecuritykit.access.core.base import AccessMatrix
from cybersecuritykit.access.utils.checks import label, labels

__all__ = [
    "access_matrix",
    "acl",
    "capability_list",
    "matrix_allows",
    "matrix_grant",
    "matrix_revoke",
]

OWN = "own"
"""The right that lets a subject change its object's column."""


def access_matrix(
    cells: Mapping[tuple[str, str], Iterable[str]],
    subjects: Iterable[str] = (),
    objects: Iterable[str] = (),
) -> AccessMatrix:
    """Build a protection state from its non-empty cells.

    Parameters
    ----------
    cells : mapping
        ``(subject, object)`` to the rights in that cell, such as
        ``{("alice", "report"): {"read", "write"}}``.
    subjects, objects : iterable of str, optional
        Extra rows and columns with no rights yet.

    Returns
    -------
    AccessMatrix

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("alice", "report"): {"own", "read"}})
    >>> m.subjects, m.objects, sorted(m.rights("alice", "report"))
    (('alice',), ('report',), ['own', 'read'])
    """
    rows = set(labels(subjects, "subject"))
    columns = set(labels(objects, "object"))
    frozen: dict[tuple[str, str], frozenset[str]] = {}
    for key, rights in cells.items():
        if not isinstance(key, tuple) or len(key) != 2:
            raise TypeError("cell keys must be (subject, object) pairs")
        s, o = label(key[0], "subject"), label(key[1], "object")
        rows.add(s)
        columns.add(o)
        held = labels(rights, "right")
        if held:
            frozen[(s, o)] = held
    return _matrix(rows, columns, frozen)


def matrix_allows(matrix: AccessMatrix, subject: str, obj: str, right: str) -> bool:
    """Whether ``right`` is in cell ``(subject, obj)``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("alice", "report"): {"read"}})
    >>> access.matrix_allows(m, "alice", "report", "read")
    True
    """
    return right in matrix.rights(subject, obj)


def acl(matrix: AccessMatrix, obj: str) -> Mapping[str, frozenset[str]]:
    """The access control list of ``obj``: its column, subject to rights.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("alice", "f"): {"read"}, ("bob", "f"): {"write"}})
    >>> sorted(access.acl(m, "f"))
    ['alice', 'bob']
    """
    return MappingProxyType({s: r for (s, o), r in sorted(matrix.cells.items()) if o == obj})


def capability_list(matrix: AccessMatrix, subject: str) -> Mapping[str, frozenset[str]]:
    """The capability list of ``subject``: its row, object to rights.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("alice", "f"): {"read"}, ("alice", "g"): {"write"}})
    >>> sorted(access.capability_list(m, "alice"))
    ['f', 'g']
    """
    return MappingProxyType({o: r for (s, o), r in sorted(matrix.cells.items()) if s == subject})


def matrix_grant(
    matrix: AccessMatrix, granter: str, grantee: str, obj: str, right: str
) -> AccessMatrix:
    """Add ``right`` to cell ``(grantee, obj)`` on ``granter``'s authority.

    The granter must own ``obj`` or hold the copy flag ``right + "*"``.

    Raises
    ------
    PermissionError
        The granter has neither.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("alice", "f"): {"own"}})
    >>> sorted(access.matrix_grant(m, "alice", "bob", "f", "read").subjects)
    ['alice', 'bob']
    """
    label(grantee, "grantee")
    label(right, "right")
    held = matrix.rights(granter, obj)
    if OWN not in held and right + "*" not in held:
        raise PermissionError(f"{granter} neither owns {obj} nor holds the copy flag {right}*")
    cells = dict(matrix.cells)
    cells[(grantee, obj)] = matrix.rights(grantee, obj) | {right}
    return _matrix({*matrix.subjects, grantee}, set(matrix.objects), cells)


def matrix_revoke(
    matrix: AccessMatrix, revoker: str, subject: str, obj: str, right: str
) -> AccessMatrix:
    """Remove ``right`` from cell ``(subject, obj)``; only an owner may.

    Raises
    ------
    PermissionError
        ``revoker`` does not own ``obj``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("alice", "f"): {"own"}, ("bob", "f"): {"read"}})
    >>> dict(access.matrix_revoke(m, "alice", "bob", "f", "read").cells)
    {('alice', 'f'): frozenset({'own'})}
    """
    if OWN not in matrix.rights(revoker, obj):
        raise PermissionError(f"{revoker} does not own {obj}")
    cells = dict(matrix.cells)
    remaining = matrix.rights(subject, obj) - {right}
    if remaining:
        cells[(subject, obj)] = remaining
    else:
        cells.pop((subject, obj), None)
    return _matrix(set(matrix.subjects), set(matrix.objects), cells)


def _matrix(
    subjects: set[str], objects: set[str], cells: Mapping[tuple[str, str], frozenset[str]]
) -> AccessMatrix:
    return AccessMatrix(
        subjects=tuple(sorted(subjects)),
        objects=tuple(sorted(objects)),
        cells=MappingProxyType(dict(sorted(cells.items()))),
    )
