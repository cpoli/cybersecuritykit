"""Dennis and Van Horn's capabilities (1966).

J. B. Dennis and E. C. Van Horn, "Programming semantics for
multiprogrammed computations", *Communications of the ACM* 9(3), 143-155
(1966). A computation runs in a *sphere of protection* given by its list of
capabilities, the C-list. Each capability names one object and the rights
it conveys, and a process refers to objects only by an index into its own
C-list, so it cannot even name what it has not been given. A process may
pass on a capability with fewer rights, never more.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import AccessMatrix, Capability
from cybersecuritykit.access.systems.matrix import capability_list
from cybersecuritykit.access.utils.checks import label, labels

__all__ = [
    "capability",
    "capability_attenuate",
    "capability_invoke",
    "matrix_to_capabilities",
]


def capability(obj: str, rights: Iterable[str]) -> Capability:
    """A capability for ``obj`` conveying ``rights``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.capability("draft", {"read"})
    Capability(obj='draft', rights=frozenset({'read'}))
    """
    held = labels(rights, "right")
    if not held:
        raise ValueError("a capability conveys at least one right")
    return Capability(obj=label(obj, "object"), rights=held)


def capability_invoke(clist: Sequence[Capability], index: int, right: str) -> bool:
    """Whether entry ``index`` of the C-list exists and conveys ``right``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> clist = (access.capability("draft", {"read"}),)
    >>> access.capability_invoke(clist, 0, "read"), access.capability_invoke(clist, 0, "write")
    (True, False)
    """
    _validation.integer(index, "index")
    return index < len(clist) and right in clist[index].rights


def capability_attenuate(cap: Capability, rights: Iterable[str]) -> Capability:
    """A copy of ``cap`` with only ``rights``, which must be a subset of its own.

    Raises
    ------
    PermissionError
        ``rights`` contains a right ``cap`` does not convey.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> cap = access.capability("draft", {"read", "write"})
    >>> sorted(access.capability_attenuate(cap, {"read"}).rights)
    ['read']
    """
    weaker = capability(cap.obj, rights)
    if not weaker.rights <= cap.rights:
        raise PermissionError("attenuation cannot amplify a capability")
    return weaker


def matrix_to_capabilities(matrix: AccessMatrix) -> Mapping[str, tuple[Capability, ...]]:
    """Each subject's C-list: its row of the access matrix, object by object.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("p1", "f"): {"read"}})
    >>> access.matrix_to_capabilities(m)["p1"]
    (Capability(obj='f', rights=frozenset({'read'})),)
    """
    return MappingProxyType(
        {
            s: tuple(Capability(o, r) for o, r in capability_list(matrix, s).items())
            for s in matrix.subjects
        }
    )
