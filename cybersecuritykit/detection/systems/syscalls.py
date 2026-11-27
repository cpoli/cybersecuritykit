"""Forrest's sense of self: short system-call sequences of a privileged program.

Forrest, Hofmeyr, Somayaji and Longstaff (1996) observed that the short
sequences of system calls a program makes are a stable signature of its
normal behaviour, and that an exploit, which makes the program do
something it was not written to do, produces sequences never seen before.
The 1996 paper stored, for each call, which calls followed it at each
offset up to the window length (*lookahead pairs*); the follow-up work of
Hofmeyr, Forrest and Somayaji (1998) stored whole windows (*sequences*).

The traces come from a toy request-serving daemon, not a real program: it
starts up, serves a few requests along one of three code paths, and exits.
An exploited run hijacks one request into a privilege change and a shell.
"""

import random
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.detection.core.base import NgramModel, NgramScore, SyscallTrace

__all__ = ["NGRAM_METHODS", "ngram_model", "ngram_score", "syscall_trace"]

NGRAM_METHODS = ("pairs", "sequences")
"""Database layouts of :func:`ngram_model`."""

_STARTUP = ("execve", "brk", "open", "mmap", "mmap", "close", "socket", "bind", "listen")
_PATHS = (
    ("accept", "read", "open", "fstat", "read", "write", "close", "close"),
    ("accept", "read", "stat", "open", "mmap", "write", "munmap", "close", "close"),
    ("accept", "read", "write", "close"),
)
_EXPLOIT = ("accept", "read", "read", "setuid", "execve", "dup2", "dup2", "write")
_SHUTDOWN = ("close", "exit")


def syscall_trace(
    requests: int = 5, *, exploited: bool = False, seed: int = DEFAULT_SEED
) -> SyscallTrace:
    """One run of the toy daemon, as the system calls it made.

    Parameters
    ----------
    requests : int, optional
        Requests served, at least 1. Each takes a static, dynamic or error path.
    exploited : bool, optional
        Replace one request, at random, with the exploit's calls.
    seed : int, optional
        Seed of the request paths.

    Returns
    -------
    SyscallTrace
        Labelled ``"exploited"`` or ``"normal"``.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> trace = detection.syscall_trace(2, seed=1)
    >>> trace.calls[:3], trace.calls[-2:]
    (('execve', 'brk', 'open'), ('close', 'exit'))
    """
    _validation.integer(requests, "requests", minimum=1)
    if not isinstance(exploited, bool):
        raise TypeError("exploited must be a bool")
    _validation.seed(seed)
    rng = random.Random(seed)
    paths = [rng.choice(_PATHS) for _ in range(requests)]
    if exploited:
        paths[rng.randrange(requests)] = _EXPLOIT
    calls = [*_STARTUP]
    for path in paths:
        calls.extend(path)
    calls.extend(_SHUTDOWN)
    return SyscallTrace(tuple(calls), "exploited" if exploited else "normal")


def _check_trace(trace: SyscallTrace) -> SyscallTrace:
    if not isinstance(trace, SyscallTrace):
        raise TypeError("traces must be SyscallTrace records")
    return trace


def _windows(calls: tuple[str, ...], n: int) -> list[tuple[str, ...]]:
    if len(calls) <= n:
        return [calls]
    return [calls[i : i + n] for i in range(len(calls) - n + 1)]


def _pairs(window: tuple[str, ...]) -> list[tuple[str | int, ...]]:
    return [(window[0], offset, window[offset]) for offset in range(1, len(window))]


def ngram_model(traces: Iterable[SyscallTrace], *, n: int = 6, method: str = "pairs") -> NgramModel:
    """The database of normal behaviour learned from training traces.

    Parameters
    ----------
    traces : iterable of SyscallTrace
        Normal runs; at least one.
    n : int, optional
        Window length, at least 2. A trace shorter than ``n`` is one window.
    method : str, optional
        ``"pairs"`` stores ``(call, offset, later_call)`` for every offset
        below ``n``; ``"sequences"`` stores every window of ``n`` calls.

    Returns
    -------
    NgramModel

    References
    ----------
    S. Forrest, S. A. Hofmeyr, A. Somayaji and T. A. Longstaff, "A sense of
    self for Unix processes", *IEEE Symposium on Security and Privacy*,
    120-128, 1996.

    Examples
    --------
    The worked example of Forrest et al. (1996), with lookahead 3:

    >>> from cybersecuritykit import detection
    >>> calls = ("open", "read", "mmap", "mmap", "open", "getrlimit", "mmap", "close")
    >>> model = detection.ngram_model([detection.SyscallTrace(calls)], n=4)
    >>> len(model)
    17
    >>> odd = ("open", "read", "mmap", "open", "open", "getrlimit", "mmap", "close")
    >>> detection.ngram_score(model, detection.SyscallTrace(odd)).mismatches
    4
    """
    training = tuple(_check_trace(trace) for trace in traces)
    if not training:
        raise ValueError("traces must not be empty")
    _validation.integer(n, "n", minimum=2)
    if method not in NGRAM_METHODS:
        raise ValueError(f"method must be one of {NGRAM_METHODS}")
    entries: set[tuple[str | int, ...]] = set()
    for trace in training:
        if method == "pairs":
            for start in range(len(trace.calls)):
                entries.update(_pairs(trace.calls[start : start + n]))
        else:
            entries.update(_windows(trace.calls, n))
    return NgramModel(n, method, frozenset(entries))


def ngram_score(model: NgramModel, trace: SyscallTrace) -> NgramScore:
    """Count the pairs or windows of ``trace`` that the model has never seen.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> normal = [detection.syscall_trace(8, seed=s) for s in range(20)]
    >>> model = detection.ngram_model(normal)
    >>> detection.ngram_score(model, detection.syscall_trace(8, seed=99)).mismatches
    0
    >>> detection.ngram_score(model, detection.syscall_trace(8, exploited=True)).mismatches > 0
    True
    """
    if not isinstance(model, NgramModel):
        raise TypeError("model must come from ngram_model()")
    _check_trace(trace)
    mismatches = checked = anomalous = 0
    if model.method == "pairs":
        for start in range(len(trace.calls)):
            pairs = _pairs(trace.calls[start : start + model.n])
            missing = sum(pair not in model.entries for pair in pairs)
            mismatches += missing
            checked += len(pairs)
            anomalous += missing > 0
    else:
        for window in _windows(trace.calls, model.n):
            missing = window not in model.entries
            mismatches += missing
            checked += 1
            anomalous += missing
    return NgramScore(mismatches, checked, anomalous)
