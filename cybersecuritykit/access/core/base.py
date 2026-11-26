"""Frozen result dataclasses for :mod:`cybersecuritykit.access`.

Subjects, objects, rights, roles and attributes are plain strings, so one
scenario can be written once and checked against every model on the page.
Mappings held by these dataclasses are read-only views.
"""

from collections.abc import Callable, Hashable, Mapping
from dataclasses import dataclass

__all__: list[str] = [
    "ABACCondition",
    "ABACDecision",
    "ABACPolicy",
    "ABACRule",
    "AccessMatrix",
    "AccessRequest",
    "Assertion",
    "Capability",
    "ChineseWallResult",
    "ClarkWilsonDecision",
    "ClarkWilsonPolicy",
    "ClarkWilsonRun",
    "ComplianceResult",
    "DeputyResult",
    "HRUCommand",
    "HRUStep",
    "HRUSystem",
    "MediationResult",
    "NoninterferenceResult",
    "PrivilegeAudit",
    "RBACPolicy",
    "RBACSize",
    "RelationTuple",
    "SafetyResult",
    "SecurityLevel",
    "StateMachine",
    "TCSECRating",
    "TakeGrantGraph",
    "TakeGrantResult",
    "TakeGrantStep",
    "ZanzibarCheck",
]


@dataclass(frozen=True)
class AccessMatrix:
    """Lampson's protection state: one row per subject, one column per object.

    Attributes
    ----------
    subjects : tuple of str
        Row names, sorted.
    objects : tuple of str
        Column names, sorted. In the HRU model every subject is also an object.
    cells : mapping
        ``(subject, object)`` to the non-empty frozenset of rights in that cell;
        empty cells are absent.
    """

    subjects: tuple[str, ...]
    objects: tuple[str, ...]
    cells: Mapping[tuple[str, str], frozenset[str]]

    def rights(self, subject: str, obj: str) -> frozenset[str]:
        """Rights in cell ``(subject, obj)``, empty if none."""
        return self.cells.get((subject, obj), frozenset())


@dataclass(frozen=True)
class Capability:
    """An unforgeable ticket naming one object and the rights it conveys.

    Attributes
    ----------
    obj : str
        The object, a segment or file in Dennis and Van Horn's terms.
    rights : frozenset of str
        What the holder may do with it.
    """

    obj: str
    rights: frozenset[str]


@dataclass(frozen=True)
class AccessRequest:
    """One attempt by a subject to use a right on an object.

    Attributes
    ----------
    subject : str
    obj : str
    right : str
    path : str
        The route the request takes into the system, such as ``"syscall"``; a
        reference monitor only sees the paths it mediates.
    """

    subject: str
    obj: str
    right: str
    path: str = "syscall"


@dataclass(frozen=True)
class MediationResult:
    """What a reference monitor decided over a trace of requests.

    Attributes
    ----------
    decisions : tuple of bool
        Whether each request went through, mediated or not.
    audit : tuple of AccessRequest
        The requests the monitor saw, in order: its audit trail.
    bypassed : int
        Requests on unmediated paths, which went through unchecked.
    violations : int
        Requests that went through although the policy forbids them.
    """

    decisions: tuple[bool, ...]
    audit: tuple[AccessRequest, ...]
    bypassed: int
    violations: int


@dataclass(frozen=True)
class SecurityLevel:
    """A point in the lattice of levels: a rank and a set of categories.

    Used for Bell-LaPadula clearances and classifications and for Biba
    integrity levels. ``a`` dominates ``b`` when ``a.rank >= b.rank`` and
    ``a.categories`` contains ``b.categories``.

    Attributes
    ----------
    rank : int
        Hierarchical level, 0 lowest.
    categories : frozenset of str
        Compartments, such as ``{"NUCLEAR", "NATO"}``.
    """

    rank: int
    categories: frozenset[str] = frozenset()


@dataclass(frozen=True)
class PrivilegeAudit:
    """How far a protection state is from least privilege on a workload.

    Attributes
    ----------
    granted : int
        ``(subject, object, right)`` triples the matrix grants.
    used : int
        Granted triples the workload exercised.
    excess : AccessMatrix
        Granted rights never used: what least privilege would remove.
    denied : tuple of AccessRequest
        Requests the matrix refused: fail-safe defaults at work.
    """

    granted: int
    used: int
    excess: AccessMatrix
    denied: tuple[AccessRequest, ...]


@dataclass(frozen=True)
class HRUCommand:
    """A Harrison-Ruzzo-Ullman command: conditions, then primitive operations.

    Attributes
    ----------
    name : str
    parameters : tuple of str
        Formal parameters, bound to subjects or objects when the command runs.
    conditions : tuple of tuple of str
        ``(right, subject_parameter, object_parameter)`` triples that must all
        hold before any operation runs.
    operations : tuple of tuple of str
        Primitive operations in order: ``("enter", right, s, o)``,
        ``("delete", right, s, o)``, ``("create_subject", s)``,
        ``("create_object", o)``, ``("destroy_subject", s)`` and
        ``("destroy_object", o)``.
    """

    name: str
    parameters: tuple[str, ...]
    conditions: tuple[tuple[str, str, str], ...]
    operations: tuple[tuple[str, ...], ...]


@dataclass(frozen=True)
class HRUStep:
    """One command run with actual arguments.

    Attributes
    ----------
    command : str
    arguments : tuple of str
    """

    command: str
    arguments: tuple[str, ...]


@dataclass(frozen=True)
class HRUSystem:
    """An HRU protection system: an initial matrix and its commands.

    Attributes
    ----------
    matrix : AccessMatrix
    commands : tuple of HRUCommand
    """

    matrix: AccessMatrix
    commands: tuple[HRUCommand, ...]


@dataclass(frozen=True)
class SafetyResult:
    """Outcome of a bounded search for a leak of one right.

    Attributes
    ----------
    leaked : bool
        A reachable state holds the right in a cell that lacked it initially.
    witness : tuple of HRUStep
        The commands that produce the leak, shortest first found; empty if none.
    states : int
        Distinct protection states visited, the cost of the search.
    depth : int
        Length of the longest command sequence explored.
    exhausted : bool
        Every state within the bounds was explored. ``False`` with no leak
        means the answer is unknown: the search stopped at its depth bound.
    final : AccessMatrix or None
        The leaking state, or ``None``.
    """

    leaked: bool
    witness: tuple[HRUStep, ...]
    states: int
    depth: int
    exhausted: bool
    final: AccessMatrix | None


@dataclass(frozen=True)
class TakeGrantGraph:
    """A take-grant protection graph.

    Attributes
    ----------
    subjects : frozenset of str
        Vertices that can act.
    objects : frozenset of str
        Passive vertices.
    edges : frozenset of tuple of str
        ``(source, target, right)``: the source holds ``right`` over the target.
        ``"t"`` is take and ``"g"`` is grant.
    """

    subjects: frozenset[str]
    objects: frozenset[str]
    edges: frozenset[tuple[str, str, str]]


@dataclass(frozen=True)
class TakeGrantStep:
    """One rule application in a take-grant derivation.

    Attributes
    ----------
    rule : str
        ``"take"``, ``"grant"`` or ``"create"``.
    actor : str
        The subject applying the rule.
    via : str
        For take, the vertex taken from; for grant, the vertex granted to; for
        create, the new vertex.
    edge : tuple of str
        The ``(source, target, right)`` edge the step adds.
    """

    rule: str
    actor: str
    via: str
    edge: tuple[str, str, str]


@dataclass(frozen=True)
class TakeGrantResult:
    """Outcome of a take-grant sharing search.

    Attributes
    ----------
    shared : bool
        ``x`` can acquire the right over ``y``.
    derivation : tuple of TakeGrantStep
        Only the steps the final edge depends on, in an order that runs.
    rule_applications : int
        Edges the saturation added in total, the cost of the search.
    created : int
        Fresh vertices the derivation uses.
    """

    shared: bool
    derivation: tuple[TakeGrantStep, ...]
    rule_applications: int
    created: int


@dataclass(frozen=True)
class StateMachine:
    """A deterministic system with users at security levels (Goguen-Meseguer).

    Attributes
    ----------
    initial : hashable
        The start state.
    step : callable
        ``step(state, user, command)`` returns the next state.
    observe : callable
        ``observe(state, user)`` returns what ``user`` can see.
    levels : mapping
        User to level; a user may be influenced only by users at or below it.
    """

    initial: Hashable
    step: Callable[[Hashable, str, str], Hashable]
    observe: Callable[[Hashable, str], Hashable]
    levels: Mapping[str, int]


@dataclass(frozen=True)
class NoninterferenceResult:
    """Outcome of an exhaustive noninterference check up to a length.

    Attributes
    ----------
    holds : bool
        Purging higher users' commands never changed what the observer saw.
    counterexample : tuple of tuple of str or None
        A shortest ``(user, command)`` sequence that interferes, or ``None``.
    sequences : int
        Input sequences checked.
    observed : hashable
        The observer's view after the counterexample, or ``None``.
    purged : hashable
        Its view after the purged counterexample, or ``None``.
    """

    holds: bool
    counterexample: tuple[tuple[str, str], ...] | None
    sequences: int
    observed: Hashable
    purged: Hashable


@dataclass(frozen=True)
class TCSECRating:
    """An Orange Book evaluation class from a set of system features.

    Attributes
    ----------
    rating : str
        ``"D"``, ``"C1"``, ``"C2"``, ``"B1"``, ``"B2"``, ``"B3"`` or ``"A1"``.
    satisfied : tuple of str
        The features that count towards the rating.
    missing : tuple of str
        Features the next class adds, empty at A1.
    next_class : str or None
        The class above ``rating``, ``None`` at A1.
    """

    rating: str
    satisfied: tuple[str, ...]
    missing: tuple[str, ...]
    next_class: str | None


@dataclass(frozen=True)
class ClarkWilsonPolicy:
    """The Clark-Wilson certification and enforcement relations.

    Attributes
    ----------
    certified : frozenset of tuple of str
        ``(tp, cdi)`` pairs: the transformation procedure is certified to keep
        that constrained data item valid (rule C2).
    authorized : frozenset of tuple
        ``(user, tp, cdis)`` triples, ``cdis`` a frozenset: who may run which
        procedure on which items (rule E2).
    """

    certified: frozenset[tuple[str, str]]
    authorized: frozenset[tuple[str, str, frozenset[str]]]


@dataclass(frozen=True)
class ClarkWilsonDecision:
    """Whether one transformation request may run.

    Attributes
    ----------
    allowed : bool
    reason : str
        ``"ok"``, ``"uncertified"`` (rule E1) or ``"unauthorized"`` (rule E2).
    user : str
    tp : str
    """

    allowed: bool
    reason: str
    user: str
    tp: str


@dataclass(frozen=True)
class ClarkWilsonRun:
    """A sequence of requests run against a Clark-Wilson ledger.

    Attributes
    ----------
    state : mapping
        Constrained data items to their final values.
    log : tuple of ClarkWilsonDecision
        Every decision, the append-only log of rule C4.
    valid : tuple of bool
        The integrity verification procedure after each request.
    """

    state: Mapping[str, int]
    log: tuple[ClarkWilsonDecision, ...]
    valid: tuple[bool, ...]


@dataclass(frozen=True)
class DeputyResult:
    """What a privileged program did on a caller's behalf.

    Attributes
    ----------
    written : bool
        The deputy wrote the file the caller named.
    target : str
    authority : str
        Whose authority the write used: ``"deputy"`` (ambient, ACL style) or
        ``"caller"`` (a capability the caller passed).
    misused : bool
        The write succeeded although the caller itself could not write the target.
    """

    written: bool
    target: str
    authority: str
    misused: bool


@dataclass(frozen=True)
class ChineseWallResult:
    """Decisions of a Brewer-Nash Chinese wall over a trace.

    Attributes
    ----------
    decisions : tuple of bool
    accessed : mapping
        Subject to the company datasets it has read, in order of first access.
    """

    decisions: tuple[bool, ...]
    accessed: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True)
class RBACPolicy:
    """An RBAC96 policy with a role hierarchy and separation of duty.

    Attributes
    ----------
    user_roles : frozenset of tuple of str
        ``(user, role)`` assignments.
    role_permissions : frozenset of tuple
        ``(role, (object, right))`` assignments.
    hierarchy : frozenset of tuple of str
        ``(senior, junior)``: the senior role inherits the junior's permissions.
    ssd : tuple of tuple
        Static separation of duty: ``(roles, n)`` means no user is assigned
        ``n`` or more of ``roles``, counting inherited roles.
    dsd : tuple of tuple
        Dynamic separation of duty: the same limit on the roles active in one
        session.
    """

    user_roles: frozenset[tuple[str, str]]
    role_permissions: frozenset[tuple[str, tuple[str, str]]]
    hierarchy: frozenset[tuple[str, str]]
    ssd: tuple[tuple[frozenset[str], int], ...]
    dsd: tuple[tuple[frozenset[str], int], ...]


@dataclass(frozen=True)
class RBACSize:
    """Administrative size of the same policy as RBAC and as a matrix.

    Attributes
    ----------
    user_roles : int
    role_permissions : int
    hierarchy : int
    matrix_entries : int
        ``(user, object, right)`` triples the policy grants.
    """

    user_roles: int
    role_permissions: int
    hierarchy: int
    matrix_entries: int


@dataclass(frozen=True)
class Assertion:
    """A trust-management assertion: a policy or a credential.

    Attributes
    ----------
    authorizer : str
        ``"POLICY"`` for the local policy, otherwise the key that issued it.
    licensees : tuple of str
        Keys the assertion delegates to.
    threshold : int
        How many licensees must support the request, 1 for "any of".
    conditions : mapping
        Action attribute to its allowed values; all must match.
    """

    authorizer: str
    licensees: tuple[str, ...]
    threshold: int
    conditions: Mapping[str, frozenset[str]]


@dataclass(frozen=True)
class ComplianceResult:
    """Answer of a compliance checker.

    Attributes
    ----------
    complies : bool
        The local policy supports the request.
    used : tuple of int
        Indices of the assertions that fired, in firing order.
    supporters : frozenset of str
        Keys and ``"POLICY"`` that end up supporting the request.
    rounds : int
        Passes over the assertions until nothing changed.
    """

    complies: bool
    used: tuple[int, ...]
    supporters: frozenset[str]
    rounds: int


@dataclass(frozen=True)
class ABACCondition:
    """One attribute test of an ABAC rule target.

    Attributes
    ----------
    attribute : str
        Such as ``"subject.role"`` or ``"environment.hour"``.
    operator : str
        ``"=="``, ``"!="``, ``"in"``, ``">="`` or ``"<="``.
    value : str, int or frozenset
        The value compared with; a frozenset for ``"in"``.
    """

    attribute: str
    operator: str
    value: str | int | frozenset[str | int]


@dataclass(frozen=True)
class ABACRule:
    """A rule: if every condition matches, the effect applies.

    Attributes
    ----------
    effect : str
        ``"Permit"`` or ``"Deny"``.
    conditions : tuple of ABACCondition
    """

    effect: str
    conditions: tuple[ABACCondition, ...]


@dataclass(frozen=True)
class ABACPolicy:
    """Rules and the algorithm that combines their effects.

    Attributes
    ----------
    rules : tuple of ABACRule
    combining : str
        ``"deny-overrides"``, ``"permit-overrides"`` or ``"first-applicable"``.
    """

    rules: tuple[ABACRule, ...]
    combining: str


@dataclass(frozen=True)
class ABACDecision:
    """A policy decision point's answer.

    Attributes
    ----------
    decision : str
        ``"Permit"``, ``"Deny"`` or ``"NotApplicable"``.
    rule : int or None
        Index of the rule that decided, ``None`` if no rule applied.
    evaluated : int
        Rules whose conditions were evaluated.
    """

    decision: str
    rule: int | None
    evaluated: int


@dataclass(frozen=True)
class RelationTuple:
    """A Zanzibar relation tuple ``object#relation@user``.

    Attributes
    ----------
    obj : str
        ``namespace:id``, such as ``"doc:readme"``.
    relation : str
    user : str
        A user id such as ``"alice"``, or a userset ``"group:eng#member"``.
    """

    obj: str
    relation: str
    user: str


@dataclass(frozen=True)
class ZanzibarCheck:
    """Answer of a Zanzibar check.

    Attributes
    ----------
    allowed : bool
    path : tuple of RelationTuple
        The stored tuples that justify ``allowed``, empty if denied.
    lookups : int
        Tuple-store reads, the cost of the check.
    """

    allowed: bool
    path: tuple[RelationTuple, ...]
    lookups: int
