"""Goguen and Meseguer's noninterference (1982).

J. A. Goguen and J. Meseguer, "Security policies and security models",
*1982 IEEE Symposium on Security and Privacy*, 11-20 (1982),
doi:10.1109/SP.1982.10014. Access rules such as Bell-LaPadula say who may
touch what, not what anyone can learn. Noninterference states the goal
directly: a group of users does not interfere with an observer if deleting
(*purging*) all their commands from any input sequence leaves the observer's
view unchanged,

.. math::

   \\operatorname{obs}_u(\\operatorname{run}(w)) =
   \\operatorname{obs}_u(\\operatorname{run}(\\operatorname{purge}_u(w)))
   \\quad\\text{for every } w.

The check here enumerates every sequence up to a length, so it proves the
property only up to that bound.
"""

from collections.abc import Callable, Hashable, Mapping, Sequence
from itertools import product
from typing import cast

from cybersecuritykit import _validation
from cybersecuritykit.access.core.base import NoninterferenceResult, StateMachine
from cybersecuritykit.access.utils.checks import label

__all__ = [
    "SHARED_FILE_COMMANDS",
    "noninterference",
    "shared_file_machine",
    "state_machine",
]

SHARED_FILE_COMMANDS: Mapping[str, tuple[str, ...]] = {
    "high": ("write", "lock", "unlock"),
    "low": ("write", "lock", "unlock"),
}
"""The commands each user of :func:`shared_file_machine` may issue."""

_POLICIES = ("none", "blp", "partitioned")


def state_machine(
    initial: Hashable,
    step: Callable[[Hashable, str, str], Hashable],
    observe: Callable[[Hashable, str], Hashable],
    levels: Mapping[str, int],
) -> StateMachine:
    """A deterministic machine whose users sit at integer ``levels``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.state_machine(0, lambda s, u, c: s + 1, lambda s, u: s, {"a": 0})
    >>> m.step(m.initial, "a", "tick")
    1
    """
    if not callable(step) or not callable(observe):
        raise TypeError("step and observe must be callable")
    frozen = {}
    for user, level in levels.items():
        _validation.integer(level, f"level of {user}")
        frozen[label(user, "user")] = level
    return StateMachine(initial=initial, step=step, observe=observe, levels=frozen)


def noninterference(
    machine: StateMachine,
    commands: Mapping[str, Sequence[str]],
    length: int,
    observer: str,
) -> NoninterferenceResult:
    """Check that users above ``observer`` do not interfere with it.

    Every sequence of 1 to ``length`` ``(user, command)`` inputs drawn from
    ``commands`` is run twice, as is and with the commands of every user at
    a higher level than ``observer`` purged, and the observer's views are
    compared. Shorter sequences come first, so a counterexample is shortest.

    Returns
    -------
    NoninterferenceResult

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> machine = access.shared_file_machine("none")
    >>> access.noninterference(machine, access.SHARED_FILE_COMMANDS, 1, "low").counterexample
    (('high', 'write'),)
    """
    _validation.integer(length, "length", minimum=1)
    if observer not in machine.levels:
        raise ValueError(f"observer {observer!r} has no level")
    inputs: list[tuple[str, str]] = []
    for user, cmds in commands.items():
        if user not in machine.levels:
            raise ValueError(f"user {user!r} has no level")
        inputs.extend((user, label(c, "command")) for c in cmds)
    ceiling = machine.levels[observer]
    checked = 0
    for n in range(1, length + 1):
        for sequence in product(inputs, repeat=n):
            checked += 1
            kept = [(u, c) for u, c in sequence if machine.levels[u] <= ceiling]
            seen = machine.observe(_run(machine, sequence), observer)
            purged = machine.observe(_run(machine, kept), observer)
            if seen != purged:
                return NoninterferenceResult(False, sequence, checked, seen, purged)
    return NoninterferenceResult(True, None, checked, None, None)


def shared_file_machine(policy: str) -> StateMachine:
    """A two-user system with a file per level and a lock, under ``policy``.

    ``"high"`` (level 1) and ``"low"`` (level 0) each ``write`` a file and
    ``lock`` or ``unlock`` a lock; ``low`` sees the low file and whether its
    last lock attempt succeeded. Under ``"none"`` high writes into the low
    file. Under ``"blp"`` high writes only its own file, but both users share
    one lock, so low can still tell whether high holds it. Under
    ``"partitioned"`` each level also has its own lock.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> machine = access.shared_file_machine("blp")
    >>> machine.observe(machine.initial, "low")
    ('', True)
    """
    if policy not in _POLICIES:
        raise ValueError(f"policy must be one of {_POLICIES}")

    def step(state: Hashable, user: str, command: str) -> Hashable:
        high_file, low_file, locks, low_got = cast(_State, state)
        slot = 1 if policy == "partitioned" and user == "high" else 0
        if command == "write":
            if user == "low" or policy == "none":
                low_file = "H" if user == "high" else "L"
            else:
                high_file = "H"
        elif command == "lock":
            ok = locks[slot] is None
            if ok:
                locks = _set(locks, slot, user)
            if user == "low":
                low_got = ok
        elif locks[slot] == user:
            locks = _set(locks, slot, None)
        return (high_file, low_file, locks, low_got)

    def observe(state: Hashable, user: str) -> Hashable:
        if user == "high":
            return state
        current = cast(_State, state)
        return (current[1], current[3])

    return state_machine(("", "", (None, None), True), step, observe, {"high": 1, "low": 0})


def _run(machine: StateMachine, sequence: Sequence[tuple[str, str]]) -> Hashable:
    state = machine.initial
    for user, command in sequence:
        state = machine.step(state, user, command)
    return state


_State = tuple[str, str, tuple[str | None, ...], bool]


def _set(locks: tuple[str | None, ...], slot: int, holder: str | None) -> tuple[str | None, ...]:
    return tuple(holder if i == slot else v for i, v in enumerate(locks))
