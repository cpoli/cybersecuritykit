"""Brewer and Nash's Chinese wall policy (1989).

D. F. C. Brewer and M. J. Nash, "The Chinese wall security policy", *1989
IEEE Symposium on Security and Privacy*, 206-214 (1989),
doi:10.1109/SECPRI.1989.36295. A consultant may work for any company, but
once they have seen one bank's data they must not see a competing bank's.
Objects belong to company datasets, and datasets to conflict-of-interest
classes. The *read rule*: a subject may read an object if it has already
accessed that company, or no company in the same conflict class. The
*write rule*: a subject may write only if it may read the object and has
read no other company's unsanitized data, which it could otherwise copy
across the wall. Unlike Bell-LaPadula the permissions depend on history.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType

from cybersecuritykit.access.core.base import ChineseWallResult
from cybersecuritykit.access.utils.checks import label, labels

__all__ = ["chinese_wall"]

_MODES = ("read", "write")


def chinese_wall(
    requests: Sequence[tuple[str, str, str]],
    datasets: Mapping[str, str],
    conflict_classes: Mapping[str, str],
    sanitized: Iterable[str] = (),
) -> ChineseWallResult:
    """Decide each ``(subject, object, mode)`` request in order.

    Parameters
    ----------
    requests : sequence of tuple
        ``(subject, object, mode)`` triples; ``mode`` is ``"read"`` or ``"write"``.
    datasets : mapping
        Object to the company it belongs to.
    conflict_classes : mapping
        Company to its conflict-of-interest class.
    sanitized : iterable of str, optional
        Public objects that belong to no company and are always readable.

    Returns
    -------
    ChineseWallResult

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> wall = access.chinese_wall(
    ...     [("ann", "a.txt", "read"), ("ann", "b.txt", "read")],
    ...     {"a.txt": "BankA", "b.txt": "BankB"}, {"BankA": "banks", "BankB": "banks"})
    >>> wall.decisions
    (True, False)
    """
    public = labels(sanitized, "object")
    for obj, company in datasets.items():
        if company not in conflict_classes:
            raise ValueError(f"company {company!r} of {obj!r} has no conflict class")
    history: dict[str, list[str]] = {}
    decisions = []
    for subject, obj, mode in requests:
        label(subject, "subject")
        if mode not in _MODES:
            raise ValueError(f"mode must be one of {_MODES}")
        if obj in public:
            decisions.append(mode == "read")
            continue
        if obj not in datasets:
            raise ValueError(f"unknown object {obj!r}")
        company = datasets[obj]
        seen = history.setdefault(subject, [])
        readable = company in seen or all(
            conflict_classes[c] != conflict_classes[company] for c in seen
        )
        allowed = readable and (mode == "read" or set(seen) <= {company})
        if allowed and company not in seen:
            seen.append(company)
        decisions.append(allowed)
    accessed = MappingProxyType({s: tuple(c) for s, c in history.items()})
    return ChineseWallResult(decisions=tuple(decisions), accessed=accessed)
