"""Symbolic execution (King, 1976) and concolic testing (DART, 2005) on the toy VM.

James King's EFFIGY ran programs on symbols instead of numbers: each variable
holds an expression over the inputs, and each branch on a symbolic value
splits execution into two paths, each carrying the condition that leads there
(King, "Symbolic Execution and Program Testing", *CACM* 19(7), 1976,
doi:10.1145/360248.360252). Solving a path condition gives an input that
drives the program down that path. Godefroid, Klarlund and Sen's DART
("Directed Automated Random Testing", PLDI 2005, doi:10.1145/1065010.1065036)
ran the program concretely on a random input while recording the symbolic
path condition, then negated its last unexplored branch and solved for the
next input; their first example is ``h(x, y)``, which aborts only when
``x != y`` and ``2*x == x + 10``.

The toy engine models registers and input bytes as linear expressions modulo
2**16 and solves path conditions by backtracking over byte values. It covers a
subset of the ISA (moves, ``ADD``, ``SUB``, ``LDB``, ``READ``, jumps,
``NOP``, ``HALT``, ``ABORT``) and rejects programs that leave it.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import ConcolicResult, Program, SymbolicPath
from cybersecuritykit.software.systems.vm import _decode, assemble

__all__: list[str] = ["concolic_test", "dart_target", "symbolic_execute"]

_MASK = 0xFFFF
_MAX_INPUT = 8


@dataclass(frozen=True)
class _Linear:
    """``constant + sum(coefficients[i] * in[i])`` modulo 2**16."""

    coefficients: tuple[int, ...]
    constant: int

    def __add__(self, other: _Linear) -> _Linear:
        terms = tuple(
            (a + b) & _MASK for a, b in zip(self.coefficients, other.coefficients, strict=True)
        )
        return _Linear(terms, (self.constant + other.constant) & _MASK)

    def __sub__(self, other: _Linear) -> _Linear:
        terms = tuple(
            (a - b) & _MASK for a, b in zip(self.coefficients, other.coefficients, strict=True)
        )
        return _Linear(terms, (self.constant - other.constant) & _MASK)

    @property
    def concrete(self) -> bool:
        return not any(self.coefficients)

    def evaluate(self, data: bytes | list[int]) -> int:
        total = self.constant + sum(c * v for c, v in zip(self.coefficients, data, strict=False))
        return total & _MASK

    def text(self) -> str:
        parts: list[str] = []
        for index, coefficient in enumerate(self.coefficients):
            if coefficient:
                signed = coefficient - 0x10000 if coefficient > 0x7FFF else coefficient
                magnitude = "" if abs(signed) == 1 else f"{abs(signed)}*"
                sign = "-" if signed < 0 else "+"
                parts.append(f"{sign} {magnitude}in[{index}]")
        constant = self.constant - 0x10000 if self.constant > 0x7FFF else self.constant
        if constant:
            parts.append(f"{'-' if constant < 0 else '+'} {abs(constant)}")
        joined = " ".join(parts)
        return joined[2:] if joined.startswith("+ ") else "-" + joined[2:]


@dataclass(frozen=True)
class _Constraint:
    expression: _Linear
    zero: bool

    def holds(self, data: bytes | list[int]) -> bool:
        return (self.expression.evaluate(data) == 0) == self.zero

    def negated(self) -> _Constraint:
        return _Constraint(self.expression, not self.zero)

    def text(self) -> str:
        return f"{self.expression.text()} {'==' if self.zero else '!='} 0"


def _level(constraint: _Constraint) -> int:
    return max(i for i, c in enumerate(constraint.expression.coefficients) if c)


def _solve(constraints: list[_Constraint], length: int) -> bytes | None:
    levels: list[list[_Constraint]] = [[] for _ in range(length)]
    for constraint in constraints:
        levels[_level(constraint)].append(constraint)
    values = [0] * length

    def search(k: int) -> bool:
        if k == length:
            return True
        for value in range(256):
            values[k] = value
            if all(c.holds(values) for c in levels[k]) and search(k + 1):
                return True
        return False

    return bytes(values) if search(0) else None


@dataclass
class _State:
    pc: int
    regs: list[_Linear]
    symbols: dict[int, _Linear]
    position: int
    path: list[_Constraint]
    steps: int


def _constant(value: int, length: int) -> _Linear:
    return _Linear((0,) * length, value & _MASK)


def _check(program: Program, input_length: int) -> None:
    if not isinstance(program, Program):
        raise TypeError("program must be a Program")
    _validation.integer(input_length, "input_length", 1)
    if input_length > _MAX_INPUT:
        raise ValueError(f"input_length must be at most {_MAX_INPUT}")


def _memory(program: Program) -> bytearray:
    memory = bytearray(0x10000)
    memory[program.text_base : program.text_base + len(program.text)] = program.text
    memory[program.data_base : program.data_base + len(program.data)] = program.data
    return memory


def _address(value: _Linear) -> int:
    if not value.concrete:
        raise ValueError("the symbolic engine cannot load from a symbolic address")
    return value.constant


def _step(state: _State, memory: bytearray, length: int) -> tuple[str, int, int] | str | None:
    """Execute one instruction; return a branch, an outcome, or None to continue."""
    instruction = _decode(memory, state.pc)
    if instruction is None:
        raise ValueError(f"no instruction at 0x{state.pc:04x}")
    state.pc += instruction.size
    name, ops, regs = instruction.mnemonic, instruction.operands, state.regs
    if name == "MOVI":
        regs[ops[0]] = _constant(ops[1], length)
    elif name == "MOV":
        regs[ops[0]] = regs[ops[1]]
    elif name == "ADD":
        regs[ops[0]] = regs[ops[0]] + regs[ops[1]]
    elif name == "SUB":
        regs[ops[0]] = regs[ops[0]] - regs[ops[1]]
    elif name == "LDB":
        address = _address(regs[ops[1]])
        regs[ops[0]] = state.symbols.get(address, _constant(memory[address], length))
    elif name == "READ":
        start = _address(regs[ops[0]])
        count = min(_address(regs[ops[1]]), length - state.position)
        for i in range(count):
            unit = tuple(int(j == state.position + i) for j in range(length))
            state.symbols[start + i] = _Linear(unit, 0)
        state.position += count
        regs[ops[1]] = _constant(count, length)
    elif name == "JMP":
        state.pc = ops[0]
    elif name in ("JZ", "JNZ"):
        return name, ops[0], ops[1]
    elif name == "HALT":
        return "exit"
    elif name == "ABORT":
        return "abort"
    elif name != "NOP":
        raise ValueError(f"the symbolic engine does not model {name}")
    return None


def _start(program: Program, length: int) -> _State:
    regs = [_constant(0, length) for _ in range(4)]
    return _State(program.address("main"), regs, {}, 0, [], 0)


def symbolic_execute(
    program: Program, input_length: int, max_paths: int = 64, max_steps: int = 1000
) -> tuple[SymbolicPath, ...]:
    """Explore every feasible path of ``program``'s ``main`` on symbolic input.

    Parameters
    ----------
    program : Program
        A program inside the engine's ISA subset.
    input_length : int
        Number of symbolic input bytes, 1 to 8.
    max_paths : int, optional
        Stop after this many complete paths.
    max_steps : int, optional
        Steps per path before it is reported as ``"timeout"``.

    Returns
    -------
    tuple of SymbolicPath
        In depth-first order, the fall-through branch first.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> [p.outcome for p in software.symbolic_execute(software.dart_target(), 2)]
    ['exit', 'abort', 'exit']
    """
    _check(program, input_length)
    _validation.integer(max_paths, "max_paths", 1)
    _validation.integer(max_steps, "max_steps", 1)
    memory = _memory(program)
    pending = [_start(program, input_length)]
    paths: list[SymbolicPath] = []
    while pending and len(paths) < max_paths:
        state = pending.pop()
        outcome = None
        while outcome is None:
            if state.steps == max_steps:
                outcome = "timeout"
                break
            state.steps += 1
            event = _step(state, memory, input_length)
            if isinstance(event, tuple):
                name, register, target = event
                condition = state.regs[register]
                if condition.concrete:
                    if (condition.constant == 0) == (name == "JZ"):
                        state.pc = target
                    continue
                # fall through when the jump is not taken; the jump becomes a new state
                taken = _Constraint(condition, name == "JZ")
                jump = _State(
                    target,
                    list(state.regs),
                    dict(state.symbols),
                    state.position,
                    [*state.path, taken],
                    state.steps,
                )
                if _solve(jump.path, input_length) is not None:
                    pending.append(jump)
                state.path.append(taken.negated())
                if _solve(state.path, input_length) is None:
                    outcome = "infeasible"
            else:
                outcome = event
        if outcome != "infeasible":
            example = _solve(state.path, input_length)
            assert example is not None
            paths.append(SymbolicPath(tuple(c.text() for c in state.path), outcome, example))
    return tuple(paths)


def _concolic_run(
    program: Program, memory: bytearray, data: bytes, max_steps: int
) -> tuple[list[_Constraint], str]:
    state = _start(program, len(data))
    for _ in range(max_steps):
        event = _step(state, memory, len(data))
        if isinstance(event, tuple):
            name, register, target = event
            condition = state.regs[register]
            is_zero = condition.evaluate(data) == 0
            if not condition.concrete:
                state.path.append(_Constraint(condition, is_zero))
            if is_zero == (name == "JZ"):
                state.pc = target
        elif event is not None:
            return state.path, event
    return state.path, "timeout"


def concolic_test(
    program: Program,
    input_length: int,
    max_iterations: int = 32,
    seed: int = DEFAULT_SEED,
    max_steps: int = 1000,
) -> ConcolicResult:
    """Search for an ``ABORT`` the DART way: run, negate a branch, solve, repeat.

    The first input is random. After each run, every prefix of its path
    condition with its last branch negated becomes a candidate; the deepest
    untried candidate is solved and run next.

    Parameters
    ----------
    program : Program
        A program inside the engine's ISA subset.
    input_length : int
        Input bytes, 1 to 8.
    max_iterations : int, optional
        Largest number of runs.
    seed : int, optional
        Seed of the first input.
    max_steps : int, optional
        Steps per run.

    Returns
    -------
    ConcolicResult
        Every input run and the first crash.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.concolic_test(software.magic_target(b"CSK!"), 4).crash
    b'CSK!'
    """
    _check(program, input_length)
    _validation.integer(max_iterations, "max_iterations", 1)
    _validation.seed(seed)
    _validation.integer(max_steps, "max_steps", 1)
    memory = _memory(program)
    rng = random.Random(seed)
    pending = [bytes(rng.randrange(256) for _ in range(input_length))]
    tried: set[tuple[_Constraint, ...]] = set()
    inputs: list[bytes] = []
    paths: list[tuple[str, ...]] = []
    while pending and len(inputs) < max_iterations:
        data = pending.pop()
        path, outcome = _concolic_run(program, memory, data, max_steps)
        inputs.append(data)
        paths.append(tuple(c.text() for c in path))
        if outcome == "abort":
            return ConcolicResult(tuple(inputs), tuple(paths), data)
        tried.add(tuple(path))
        for j in range(len(path)):
            candidate = (*path[:j], path[j].negated())
            if candidate in tried:
                continue
            tried.add(candidate)
            solution = _solve(list(candidate), input_length)
            if solution is not None:
                pending.append(solution)
    return ConcolicResult(tuple(inputs), tuple(paths), None)


def dart_target() -> Program:
    """Return DART's first example, ``h(x, y)``, on two input bytes.

    It aborts exactly when ``x != y`` and ``2*x == x + 10``, that is when
    ``x == 10`` and ``y != 10``: about one random input in 260.

    Returns
    -------
    Program
        The toy program.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.dart_target(), bytes([10, 0])).outcome
    'abort'
    """
    return assemble(
        """
main:
    MOVI r0, xy
    MOVI r1, 2
    READ r0, r1
    MOVI r0, xy
    LDB r1, r0
    MOVI r2, 1
    ADD r0, r2
    LDB r2, r0
    MOV r3, r1
    SUB r3, r2
    JZ r3, done
    MOV r3, r1
    ADD r3, r1
    SUB r3, r1
    MOVI r0, 10
    SUB r3, r0
    JNZ r3, done
    ABORT
done:
    HALT
.data
xy: .zero 2
"""
    )
