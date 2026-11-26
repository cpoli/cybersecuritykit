"""Harrison, Ruzzo and Ullman's protection systems and the safety problem (1976).

M. A. Harrison, W. L. Ruzzo and J. D. Ullman, "Protection in operating
systems", *Communications of the ACM* 19(8), 461-471 (1976),
doi:10.1145/360303.360333. A protection system is an access matrix plus a
finite set of *commands*, each a conjunction of conditions
:math:`r \\in A[s, o]` followed by primitive operations (enter, delete,
create and destroy). The system is *safe* for a right :math:`r` if no
sequence of commands can enter :math:`r` into a cell that lacked it. HRU
proved safety undecidable by encoding any Turing machine as a protection
system whose leak of the halting state means the machine halts; with
mono-operational commands it is decidable. Safety here is a breadth-first
search bounded by depth, creations and states, and
:func:`turing_machine_hru` builds the HRU encoding of a machine.
"""

from collections.abc import Iterable, Mapping, Sequence
from itertools import product

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import (
    AccessMatrix,
    HRUCommand,
    HRUStep,
    HRUSystem,
    SafetyResult,
)
from cybersecuritykit.access.systems.matrix import OWN, _matrix
from cybersecuritykit.access.utils.checks import label

__all__ = ["hru_apply", "hru_command", "hru_safety", "hru_system", "turing_machine_hru"]

_ARITY = {
    "enter": 4,
    "delete": 4,
    "create_subject": 2,
    "create_object": 2,
    "destroy_subject": 2,
    "destroy_object": 2,
}
_CREATES = ("create_subject", "create_object")
END = "end"
"""The right marking the last tape cell in the Turing machine encoding."""


def hru_command(
    name: str,
    parameters: Sequence[str],
    conditions: Iterable[Sequence[str]],
    operations: Iterable[Sequence[str]],
) -> HRUCommand:
    """A command ``name(parameters)``: if every condition holds, run the operations.

    Parameters
    ----------
    name : str
    parameters : sequence of str
        Distinct formal parameters.
    conditions : iterable of tuple
        ``(right, subject_parameter, object_parameter)`` triples.
    operations : iterable of tuple
        ``("enter", right, s, o)``, ``("delete", right, s, o)``,
        ``("create_subject", s)``, ``("create_object", o)``,
        ``("destroy_subject", s)`` or ``("destroy_object", o)``, where ``s``
        and ``o`` are parameters and rights are constants.

    Raises
    ------
    ValueError
        Repeated parameters, an undeclared parameter, or a malformed
        condition or operation.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> confer = access.hru_command(
    ...     "confer_read", ("owner", "friend", "f"),
    ...     [("own", "owner", "f")], [("enter", "read", "friend", "f")])
    >>> confer.parameters
    ('owner', 'friend', 'f')
    """
    label(name, "name")
    params = tuple(label(p, "parameter") for p in parameters)
    if len(set(params)) != len(params):
        raise ValueError("parameters must be distinct")
    conds = []
    for c in conditions:
        if len(c) != 3:
            raise ValueError(f"condition {tuple(c)!r} must be (right, subject, object)")
        right, s, o = (label(x, "condition") for x in c)
        _declared((s, o), params)
        conds.append((right, s, o))
    ops = []
    for op in operations:
        kind = op[0]
        if kind not in _ARITY:
            raise ValueError(f"unknown operation {kind!r}")
        if len(op) != _ARITY[kind]:
            raise ValueError(f"operation {tuple(op)!r} needs {_ARITY[kind]} fields")
        fields = tuple(label(x, "operation field") for x in op)
        _declared(fields[-2:] if len(fields) == 4 else fields[1:], params)
        ops.append(fields)
    return HRUCommand(name=name, parameters=params, conditions=tuple(conds), operations=tuple(ops))


def hru_system(matrix: AccessMatrix, commands: Iterable[HRUCommand]) -> HRUSystem:
    """A protection system: an initial ``matrix`` and its ``commands``.

    Every subject is added as an object too, as in HRU.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> system = access.hru_system(access.access_matrix({}, subjects=["alice"]), [])
    >>> system.matrix.objects
    ('alice',)
    """
    cmds = tuple(commands)
    for c in cmds:
        if not isinstance(c, HRUCommand):
            raise TypeError(f"commands must be HRUCommand, not {type(c).__name__}")
    m = _matrix(set(matrix.subjects), {*matrix.objects, *matrix.subjects}, matrix.cells)
    return HRUSystem(matrix=m, commands=cmds)


def hru_apply(matrix: AccessMatrix, command: HRUCommand, arguments: Sequence[str]) -> AccessMatrix:
    """Run ``command`` on ``matrix`` with actual ``arguments``.

    Raises
    ------
    PermissionError
        A condition does not hold; the matrix is unchanged.
    ValueError
        Wrong number of arguments, a created name that already exists, or
        an operation on a subject or object that does not exist.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> confer = access.hru_command(
    ...     "confer_read", ("owner", "friend", "f"),
    ...     [("own", "owner", "f")], [("enter", "read", "friend", "f")])
    >>> m = access.access_matrix({("alice", "f"): {"own"}}, subjects=["bob"])
    >>> sorted(access.hru_apply(m, confer, ("alice", "bob", "f")).rights("bob", "f"))
    ['read']
    """
    if len(arguments) != len(command.parameters):
        raise ValueError(
            f"{command.name} takes {len(command.parameters)} arguments, got {len(arguments)}"
        )
    bind = dict(zip(command.parameters, (label(a, "argument") for a in arguments), strict=True))
    for right, s, o in command.conditions:
        if right not in matrix.rights(bind[s], bind[o]):
            raise PermissionError(f"{command.name} needs {right} in ({bind[s]}, {bind[o]})")
    subjects = set(matrix.subjects)
    objects = {*matrix.objects, *subjects}
    cells = {key: set(rights) for key, rights in matrix.cells.items()}
    for op in command.operations:
        kind, names = op[0], [bind[p] for p in op[-2:]] if len(op) == 4 else [bind[op[1]]]
        if kind in _CREATES:
            if names[0] in objects:
                raise ValueError(f"{names[0]} already exists")
            objects.add(names[0])
            if kind == "create_subject":
                subjects.add(names[0])
        elif kind in ("enter", "delete"):
            s, o = names
            _exists(s, subjects, "subject")
            _exists(o, objects, "object")
            if kind == "enter":
                cells.setdefault((s, o), set()).add(op[1])
            else:
                cells.get((s, o), set()).discard(op[1])
        elif kind == "destroy_subject":
            _exists(names[0], subjects, "subject")
            subjects.discard(names[0])
            objects.discard(names[0])
            cells = {k: v for k, v in cells.items() if names[0] not in k}
        else:
            if names[0] in subjects:
                raise ValueError(f"{names[0]} is a subject; destroy it with destroy_subject")
            _exists(names[0], objects, "object")
            objects.discard(names[0])
            cells = {k: v for k, v in cells.items() if k[1] != names[0]}
    return _matrix(subjects, objects, {k: frozenset(v) for k, v in cells.items() if v})


def hru_safety(
    system: HRUSystem,
    right: str,
    max_depth: int,
    max_creates: int,
    max_states: int = 100_000,
) -> SafetyResult:
    """Search breadth-first for a command sequence that leaks ``right``.

    A leak puts ``right`` into a cell that did not hold it initially. The
    general problem is undecidable, so the search is bounded: at most
    ``max_depth`` commands, ``max_creates`` created subjects or objects
    (named ``new1``, ``new2``, ...) and ``max_states`` distinct states.
    Within the creation bound, a search that runs out of states before
    the depth or state bound proves the system safe.

    Returns
    -------
    SafetyResult
        The shortest leak, or how far the search got.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> create = access.hru_command(
    ...     "create", ("p", "f"), [], [("create_object", "f"), ("enter", "own", "p", "f")])
    >>> system = access.hru_system(access.access_matrix({}, subjects=["alice"]), [create])
    >>> result = access.hru_safety(system, "own", max_depth=2, max_creates=1)
    >>> result.leaked, [step.command for step in result.witness]
    (True, ['create'])
    """
    label(right, "right")
    _validation.integer(max_depth, "max_depth")
    _validation.integer(max_creates, "max_creates")
    _validation.integer(max_states, "max_states", minimum=1)
    start = system.matrix
    initial = {key for key, rights in start.cells.items() if right in rights}
    visited = {_key(start, 0)}
    frontier: list[tuple[AccessMatrix, int, tuple[HRUStep, ...]]] = [(start, 0, ())]
    depth = 0
    while frontier:
        level: list[tuple[AccessMatrix, int, tuple[HRUStep, ...]]] = []
        for matrix, created, path in frontier:
            for command, arguments, fresh in _moves(system.commands, matrix, created, max_creates):
                try:
                    after = hru_apply(matrix, command, arguments)
                except (PermissionError, ValueError):
                    continue
                key = _key(after, created + fresh)
                if key in visited:
                    continue
                if depth == max_depth or len(visited) == max_states:
                    return SafetyResult(False, (), len(visited), depth, False, None)
                visited.add(key)
                steps = (*path, HRUStep(command.name, tuple(arguments)))
                if any(right in r and k not in initial for k, r in after.cells.items()):
                    return SafetyResult(True, steps, len(visited), depth + 1, False, after)
                level.append((after, created + fresh, steps))
        if level:
            depth += 1
        frontier = level
    return SafetyResult(False, (), len(visited), depth, True, None)


def turing_machine_hru(
    transitions: Mapping[tuple[str, str], tuple[str, str, str]],
    start: str,
    halt: str,
    tape: Sequence[str],
    head: int = 0,
    blank: str = "0",
) -> HRUSystem:
    """HRU's encoding of a Turing machine as a protection system.

    Tape cell :math:`i` is subject ``c{i}``; :math:`A[c_i, c_i]` holds its
    symbol, plus the machine state on the head cell, and ``end`` on the last
    cell; :math:`A[c_i, c_{i+1}]` holds ``own`` to chain the cells. Each
    transition ``(q, X) -> (p, Y, D)`` becomes a command, and a right move off
    the end becomes a command that creates a new cell. The system leaks
    ``halt`` exactly when the machine halts.

    Parameters
    ----------
    transitions : mapping
        ``(state, symbol)`` to ``(new_state, new_symbol, move)`` with move
        ``"L"`` or ``"R"``.
    start, halt : str
        Initial and halting states.
    tape : sequence of str
        Initial tape contents, at least one cell.
    head : int, optional
        Index of the head cell.
    blank : str, optional
        Symbol written on new cells.

    Raises
    ------
    ValueError
        A bad move, states that are also symbols, a reserved name
        (``own`` or ``end``), an empty tape or a head off the tape.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> system = access.turing_machine_hru({("A", "0"): ("H", "1", "R")}, "A", "H", ["0"])
    >>> [c.name for c in system.commands]
    ['A0R', 'A0R_end']
    """
    cells = [label(x, "tape symbol") for x in tape]
    if not cells:
        raise ValueError("tape must have at least one cell")
    _validation.integer(head, "head")
    if head >= len(cells):
        raise ValueError("head must index a tape cell")
    states, symbols = (
        {label(start, "state"), label(halt, "state")},
        {label(blank, "symbol"), *cells},
    )
    commands: list[HRUCommand] = []
    for (q, x), (p, y, move) in transitions.items():
        if move not in ("L", "R"):
            raise ValueError(f"move must be 'L' or 'R', not {move!r}")
        states |= {q, p}
        symbols |= {x, y}
        rewrite = [("delete", q, "s", "s"), ("delete", x, "s", "s"), ("enter", y, "s", "s")]
        if move == "L":
            left = [
                (op, r, "t" if a == "s" else a, "t" if b == "s" else b) for op, r, a, b in rewrite
            ]
            commands.append(
                hru_command(
                    f"{q}{x}L",
                    ("s", "t"),
                    [(OWN, "s", "t"), (q, "t", "t"), (x, "t", "t")],
                    [*left, ("enter", p, "s", "s")],
                )
            )
            continue
        commands.append(
            hru_command(
                f"{q}{x}R",
                ("s", "t"),
                [(OWN, "s", "t"), (q, "s", "s"), (x, "s", "s")],
                [*rewrite, ("enter", p, "t", "t")],
            )
        )
        commands.append(
            hru_command(
                f"{q}{x}R_end",
                ("s", "t"),
                [(END, "s", "s"), (q, "s", "s"), (x, "s", "s")],
                [
                    ("create_subject", "t"),
                    ("enter", blank, "t", "t"),
                    ("delete", END, "s", "s"),
                    ("enter", END, "t", "t"),
                    ("enter", OWN, "s", "t"),
                    *rewrite,
                    ("enter", p, "t", "t"),
                ],
            )
        )
    if states & {OWN, END} or symbols & {OWN, END}:
        raise ValueError("own and end are reserved for the encoding")
    if states & symbols:
        raise ValueError("states and symbols must be disjoint")
    names = [f"c{i}" for i in range(len(cells))]
    grid: dict[tuple[str, str], set[str]] = {(n, n): {x} for n, x in zip(names, cells, strict=True)}
    grid[(names[head], names[head])].add(start)
    grid[(names[-1], names[-1])].add(END)
    for a, b in zip(names, names[1:], strict=False):
        grid[(a, b)] = {OWN}
    matrix = _matrix(set(names), set(names), {k: frozenset(v) for k, v in grid.items()})
    return hru_system(matrix, commands)


def _declared(names: Iterable[str], params: tuple[str, ...]) -> None:
    for n in names:
        if n not in params:
            raise ValueError(f"unknown parameter {n!r}")


def _exists(name: str, pool: set[str], kind: str) -> None:
    if name not in pool:
        raise ValueError(f"{name} is not a{'n' if kind == 'object' else ''} {kind}")


def _key(matrix: AccessMatrix, created: int) -> tuple[object, ...]:
    return (matrix.subjects, matrix.objects, tuple(matrix.cells.items()), created)


def _moves(
    commands: tuple[HRUCommand, ...], matrix: AccessMatrix, created: int, max_creates: int
) -> Iterable[tuple[HRUCommand, tuple[str, ...], int]]:
    for command in commands:
        made = [op[1] for op in command.operations if op[0] in _CREATES]
        if created + len(made) > max_creates:
            continue
        fresh = {p: f"new{created + i + 1}" for i, p in enumerate(made)}
        free = [p for p in command.parameters if p not in fresh]
        for values in product(matrix.objects, repeat=len(free)):
            bind = dict(zip(free, values, strict=True)) | fresh
            yield command, tuple(bind[p] for p in command.parameters), len(made)
