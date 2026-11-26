"""Google's Zanzibar: relationship-based access control (Pang et al. 2019).

R. Pang et al., "Zanzibar: Google's consistent, global authorization
system", *2019 USENIX Annual Technical Conference*, 33-46 (2019). Access is
stored as relation tuples ``object#relation@user``, where the user may itself
be a *userset* ``group:eng#member``. Each namespace's configuration rewrites
a relation as a union of usersets: ``this`` (the tuples stored directly),
``computed_userset`` (another relation on the same object, as "every editor
is a viewer") and ``tuple_to_userset`` (follow a relation to another object,
as "viewers of the parent folder view the document"). A check is a graph
search over tuples. The real system adds intersections and exclusions,
snapshot consistency with zookies, and Leopard indexing; this version keeps
the data model and the rewrite rules.
"""

from collections.abc import Iterable, Mapping, Sequence

from cybersecuritykit.access.core.base import RelationTuple, ZanzibarCheck
from cybersecuritykit.access.utils.checks import label

__all__ = ["relation_tuple", "zanzibar_check"]

_REWRITES = {"this": 1, "computed_userset": 2, "tuple_to_userset": 3}
_THIS = (("this",),)

Config = Mapping[str, Mapping[str, Sequence[tuple[str, ...]]]]


def _object(text: str) -> str:
    namespace, _, ident = label(text, "object").partition(":")
    if not namespace or not ident:
        raise ValueError(f"object {text!r} must be namespace:id")
    return text


def relation_tuple(text: str) -> RelationTuple:
    """Parse ``object#relation@user`` into a :class:`RelationTuple`.

    Raises
    ------
    ValueError
        The text is not in that form, or an object is not ``namespace:id``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.relation_tuple("doc:readme#owner@alice")
    RelationTuple(obj='doc:readme', relation='owner', user='alice')
    """
    head, at, user = label(text, "tuple").partition("@")
    obj, hash_, relation = head.partition("#")
    if not at or not hash_ or not relation or not user:
        raise ValueError(f"tuple {text!r} must be object#relation@user")
    if "#" in user:
        userset, _, rel = user.partition("#")
        _object(userset)
        label(rel, "relation")
    return RelationTuple(_object(obj), relation, user)


def zanzibar_check(
    tuples: Iterable[RelationTuple], config: Config, obj: str, relation: str, user: str
) -> ZanzibarCheck:
    """Whether ``user`` has ``relation`` to ``obj``.

    Parameters
    ----------
    tuples : iterable of RelationTuple
    config : mapping
        Namespace to relation to its rewrite, a sequence of ``("this",)``,
        ``("computed_userset", relation)`` and
        ``("tuple_to_userset", tupleset_relation, computed_relation)``.
        Relations not listed are ``this`` only.
    obj, relation, user : str

    Returns
    -------
    ZanzibarCheck
        With the stored tuples that justify a grant and the number of
        tuple-store reads.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> store = [access.relation_tuple("doc:a#owner@alice")]
    >>> config = {"doc": {"viewer": [("this",), ("computed_userset", "owner")]}}
    >>> access.zanzibar_check(store, config, "doc:a", "viewer", "alice").allowed
    True
    """
    label(user, "user")
    index: dict[tuple[str, str], list[RelationTuple]] = {}
    for t in tuples:
        if not isinstance(t, RelationTuple):
            raise TypeError(f"tuples must be RelationTuple, not {type(t).__name__}")
        index.setdefault((t.obj, t.relation), []).append(t)
    for relations in config.values():
        for rewrite in relations.values():
            for step in rewrite:
                if _REWRITES.get(step[0]) != len(step):
                    raise ValueError(f"unknown rewrite {step!r}")
    visited: set[tuple[str, str]] = set()
    lookups = 0

    def stored(o: str, r: str) -> list[RelationTuple]:
        nonlocal lookups
        lookups += 1
        return index.get((o, r), [])

    def search(o: str, r: str) -> tuple[RelationTuple, ...] | None:
        if (o, r) in visited:
            return None
        visited.add((o, r))
        namespace = o.partition(":")[0]
        for step in config.get(namespace, {}).get(r, _THIS):
            if step[0] == "this":
                for t in stored(o, r):
                    if t.user == user:
                        return (t,)
                    if "#" in t.user:
                        sub = search(*t.user.split("#", 1))
                        if sub is not None:
                            return (t, *sub)
            elif step[0] == "computed_userset":
                sub = search(o, step[1])
                if sub is not None:
                    return sub
            else:
                for t in stored(o, step[1]):
                    sub = search(t.user, step[2])
                    if sub is not None:
                        return (t, *sub)
        return None

    path = search(_object(obj), label(relation, "relation"))
    return ZanzibarCheck(path is not None, path or (), lookups)
