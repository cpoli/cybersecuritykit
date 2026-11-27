"""Address-space layout randomization and the brute force that defeats a small one.

PaX's ASLR (2001) loads libraries and the stack at random offsets, so a
return-into-libc attack must guess where ``system`` is. Shacham, Page, Pfaff,
Goh, Modadugu and Boneh ("On the Effectiveness of Address-Space
Randomization", CCS 2004, doi:10.1145/1030083.1030124) showed that 16 bits of
32-bit PaX randomization fall to guessing in minutes: Apache's forked children
inherit their parent's layout, so every wrong guess crashes a child but leaves
the next one at the same addresses. Without rerandomization the expected
number of guesses over ``N = 2**bits`` slides is ``(N + 1) / 2``; rerandomizing
every attempt turns it into a geometric trial with mean ``N``.

The toy VM slides libc in steps of 16 bytes over at most 8 bits.
"""

from __future__ import annotations

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import MAX_ASLR_BITS, ASLRResult, Mitigations
from cybersecuritykit.software.systems.reuse import return_into_libc
from cybersecuritykit.software.systems.vm import LIBC_BASE

__all__: list[str] = ["aslr_brute_force", "expected_attempts"]

_SLIDE = 0x10
_RERANDOMIZED_CAP = 16


def _check(bits: int, rerandomize: bool) -> None:
    _validation.integer(bits, "bits")
    if bits > MAX_ASLR_BITS:
        raise ValueError(f"bits must be at most {MAX_ASLR_BITS}")
    if type(rerandomize) is not bool:
        raise TypeError("rerandomize must be a bool")


def expected_attempts(bits: int, rerandomize: bool = False) -> float:
    """Mean number of guesses to hit libc among ``2**bits`` slides.

    Parameters
    ----------
    bits : int
        Bits of randomization.
    rerandomize : bool, optional
        Whether the target draws a new layout for every attempt.

    Returns
    -------
    float
        ``(2**bits + 1) / 2`` for a fork server, ``2**bits`` otherwise.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.expected_attempts(16)
    32768.5
    """
    _validation.integer(bits, "bits")
    if type(rerandomize) is not bool:
        raise TypeError("rerandomize must be a bool")
    slides = 2**bits
    return float(slides) if rerandomize else (slides + 1) / 2


def aslr_brute_force(
    bits: int,
    seed: int = DEFAULT_SEED,
    rerandomize: bool = False,
    max_attempts: int | None = None,
) -> ASLRResult:
    """Repeat return-into-libc against a W^X + ASLR fingerd until it works.

    Each attempt runs
    :func:`~cybersecuritykit.software.systems.reuse.return_into_libc`.

    Against a fork server (``rerandomize=False``) the layout is the same each
    time, so the attacker tries slides ``0, 1, 2, ...`` in turn. Against a
    rerandomizing target every attempt meets a layout drawn from a fresh seed,
    and the attacker keeps guessing slide 0.

    Parameters
    ----------
    bits : int
        Bits of libc randomization, at most 8.
    seed : int, optional
        Seed of the target (and of the fresh seeds when rerandomizing).
    rerandomize : bool, optional
        Draw a new layout for every attempt.
    max_attempts : int, optional
        Give up after this many; defaults to ``2**bits`` for a fork server
        (enough to try every slide) and ``16 * 2**bits`` otherwise.

    Returns
    -------
    ASLRResult
        Attempts spent and the base that worked.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.aslr_brute_force(4, seed=1).attempts
    3
    """
    _check(bits, rerandomize)
    _validation.seed(seed)
    slides = 2**bits
    if max_attempts is None:
        max_attempts = slides * (_RERANDOMIZED_CAP if rerandomize else 1)
    _validation.integer(max_attempts, "max_attempts", 1)
    mitigations = Mitigations(wx=True, aslr_bits=bits)
    seeds = random.Random(seed)
    for attempt in range(1, max_attempts + 1):
        if rerandomize:
            target_seed, guess = seeds.randrange(2**32), LIBC_BASE
        else:
            target_seed, guess = seed, LIBC_BASE + _SLIDE * ((attempt - 1) % slides)
        result = return_into_libc(mitigations, target_seed, guess)
        if result.shell_command == b"/bin/sh":
            return ASLRResult(bits, rerandomize, attempt, True, guess)
    return ASLRResult(bits, rerandomize, max_attempts, False, None)
