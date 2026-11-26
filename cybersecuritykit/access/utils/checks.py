"""Validation of the names access-control models are written in.

Subjects, objects, rights, roles, users and attributes are all non-empty
strings. Checking them in one place gives every model the same errors.
"""

from collections.abc import Iterable

from cybersecuritykit.access.core.base import AccessRequest

__all__ = ["label", "labels", "request"]


def request(value: AccessRequest) -> AccessRequest:
    """Return ``value`` if it is an :class:`AccessRequest` of non-empty names."""
    if not isinstance(value, AccessRequest):
        raise TypeError(f"requests must be AccessRequest, not {type(value).__name__}")
    for field in ("subject", "obj", "right", "path"):
        label(getattr(value, field), field)
    return value


def label(value: str, name: str) -> str:
    """Return ``value`` if it is a non-empty string.

    Raises
    ------
    TypeError
        ``value`` is not a ``str``.
    ValueError
        ``value`` is empty.
    """
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string, not {type(value).__name__}")
    if not value:
        raise ValueError(f"{name} must not be empty")
    return value


def labels(values: Iterable[str], name: str) -> frozenset[str]:
    """Return the frozenset of ``values``, each checked with :func:`label`.

    A bare string is rejected rather than read as its characters.
    """
    if isinstance(values, str):
        raise TypeError(f"{name} must be a collection of strings, not a string")
    return frozenset(label(v, name) for v in values)
