"""Fuzzing: random inputs (Miller, 1990) and coverage-guided mutation (AFL, 2013).

On a stormy night in 1988 line noise on a dial-up link crashed the Unix
utilities Barton Miller was using. His class project piped random characters
into about 90 utilities and crashed or hung a quarter to a third of them, many
through unchecked ``gets``-style buffers (Miller, Fredriksen and So, "An
Empirical Study of the Reliability of UNIX Utilities", *CACM* 33(12), 1990,
doi:10.1145/96267.96279). Random inputs, however, almost never pass a check
such as a 4-byte magic number: the chance per input is ``2**-32``. Michał
Zalewski's american fuzzy lop (2013) kept every mutated input that reached a
new control-flow edge and mutated those further, so the magic falls one byte
at a time: each correct byte is a new edge, and each needs only about 256 tries.

The VM records an edge for every control transfer, taken or not, the toy
counterpart of AFL's edge-coverage bitmap.
"""

from __future__ import annotations

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import FuzzResult, Program
from cybersecuritykit.software.systems.vm import assemble, run

__all__: list[str] = ["coverage_fuzz", "magic_target", "random_fuzz"]

_MAX_MAGIC = 8


def magic_target(magic: bytes = b"CSK!") -> Program:
    """Return a parser that aborts (the toy crash) only when its input starts with ``magic``.

    It compares one byte at a time, as compiled code for ``memcmp`` or a chain
    of ``if`` statements would, so every matching byte reaches a new edge.

    Parameters
    ----------
    magic : bytes, optional
        One to 8 bytes.

    Returns
    -------
    Program
        The toy parser.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.magic_target(), b"CSK!").outcome
    'abort'
    """
    _validation.byte_string(magic, "magic", allow_empty=False)
    if len(magic) > _MAX_MAGIC:
        raise ValueError(f"magic must be at most {_MAX_MAGIC} bytes")
    checks = "".join(
        f"""
    MOVI r0, {i}
    ADD r0, r3
    LDB r1, r0
    MOVI r2, {byte}
    SUB r1, r2
    JNZ r1, reject
"""
        for i, byte in enumerate(magic)
    )
    return assemble(
        f"""
main:
    MOVI r3, buffer
    MOVI r1, {len(magic)}
    MOV r0, r3
    READ r0, r1
{checks}
    ABORT
reject:
    HALT
.data
buffer: .zero {len(magic)}
"""
    )


def _check(program: Program, trials: int, max_length: int, seed: int) -> None:
    if not isinstance(program, Program):
        raise TypeError("program must be a Program")
    _validation.integer(trials, "trials", 1)
    _validation.integer(max_length, "max_length", 1)
    _validation.seed(seed)


def random_fuzz(
    program: Program, trials: int = 100, max_length: int = 100, seed: int = DEFAULT_SEED
) -> FuzzResult:
    """Run ``program`` on random byte strings, as Miller's ``fuzz`` did.

    Parameters
    ----------
    program : Program
        The target.
    trials : int, optional
        Inputs to run.
    max_length : int, optional
        Longest input; lengths are uniform in ``1..max_length``.
    seed : int, optional
        Seed of the inputs.

    Returns
    -------
    FuzzResult
        Crash count, the first crash and the coverage after each run.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.random_fuzz(software.magic_target(), trials=50).crashes
    0
    """
    _check(program, trials, max_length, seed)
    rng = random.Random(seed)
    edges: set[tuple[int, int]] = set()
    history: list[int] = []
    crashes, first, first_at = 0, None, None
    for execution in range(1, trials + 1):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(1, max_length)))
        result = run(program, data)
        edges |= result.coverage
        history.append(len(edges))
        if result.crashed:
            crashes += 1
            if first is None:
                first, first_at = data, execution
    return FuzzResult(trials, crashes, first, first_at, tuple(history), ())


def _mutate(data: bytes, rng: random.Random, max_length: int) -> bytes:
    buffer = bytearray(data)
    choice = rng.randrange(4)
    position = rng.randrange(len(buffer))
    if choice == 0:
        buffer[position] ^= 1 << rng.randrange(8)
    elif choice == 1 and len(buffer) < max_length:
        buffer.insert(position, rng.randrange(256))
    elif choice == 2 and len(buffer) > 1:
        del buffer[position]
    else:
        buffer[position] = rng.randrange(256)
    return bytes(buffer)


def coverage_fuzz(
    program: Program,
    trials: int = 20000,
    seeds: tuple[bytes, ...] = (b"AAAA",),
    max_length: int = 64,
    seed: int = DEFAULT_SEED,
) -> FuzzResult:
    """AFL-style fuzzing: keep inputs that reach new edges and mutate them.

    Each execution mutates one corpus entry (the newest half the time, else a
    random one) by a bit flip, a byte insertion, deletion or replacement. It
    stops at the first crash.

    Parameters
    ----------
    program : Program
        The target.
    trials : int, optional
        Largest number of executions, the seeds included.
    seeds : tuple of bytes, optional
        Starting corpus, each non-empty.
    max_length : int, optional
        Longest mutated input.
    seed : int, optional
        Seed of the mutations.

    Returns
    -------
    FuzzResult
        The first crash, the coverage curve and the final corpus.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.coverage_fuzz(software.magic_target(b"OK"), trials=20000).first_crash[:2]
    b'OK'
    """
    _check(program, trials, max_length, seed)
    if not isinstance(seeds, tuple) or not seeds or not all(type(s) is bytes and s for s in seeds):
        raise ValueError("seeds must be a non-empty tuple of bytes")
    rng = random.Random(seed)
    corpus: list[bytes] = []
    edges: set[tuple[int, int]] = set()
    history: list[int] = []
    crashes, first, first_at = 0, None, None
    for execution in range(1, trials + 1):
        if execution <= len(seeds):
            data = seeds[execution - 1]
        else:
            parent = corpus[-1] if rng.random() < 0.5 else rng.choice(corpus)
            data = _mutate(parent, rng, max_length)
        result = run(program, data)
        if not result.coverage <= edges or execution <= len(seeds):
            corpus.append(data)
        edges |= result.coverage
        history.append(len(edges))
        if result.crashed:
            crashes, first, first_at = 1, data, execution
            break
    return FuzzResult(len(history), crashes, first, first_at, tuple(history), tuple(corpus))
