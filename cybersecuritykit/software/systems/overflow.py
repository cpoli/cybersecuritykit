"""Buffer overflows on the toy VM, from Anderson's monitor to Aleph One's stack smash.

Anderson's 1972 report for the US Air Force described a monitor that copied a
user-supplied number of bytes without checking it, so a user program could
overwrite the monitor's own state (Anderson, *Computer Security Technology
Planning Study*, ESD-TR-73-51, 1972). The Morris worm used the same flaw in the
``fingerd`` daemon in 1988: ``gets`` read a request into a 512-byte stack buffer,
and an overlong one replaced the saved return address with the address of code
carried in the request itself (Spafford, "The Internet Worm Program: An
Analysis", *ACM SIGCOMM CCR* 19(1), 1989, doi:10.1145/66093.66095). Aleph One's
"Smashing the Stack for Fun and Profit" (*Phrack* 49, file 14, 1996) made the
technique routine: position-independent code, and a sled of no-ops in front of
it so that a guessed return address need only land somewhere in the sled.

Everything here runs on the package's toy VM: the "shellcode" is four toy
instructions whose only effect is the VM's ``SHELL`` stand-in.
"""

from __future__ import annotations

import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import Mitigations, Program, SmashResult, VMResult
from cybersecuritykit.software.systems.vm import STACK_TOP, assemble, run

__all__: list[str] = [
    "FINGERD_BUFFER",
    "SMASH_BUFFER",
    "anderson_overflow",
    "fingerd_attack",
    "fingerd_target",
    "monitor_target",
    "shellcode",
    "smash_target",
    "stack_smash",
]

FINGERD_BUFFER = 32
"""int: Size of the toy fingerd's request buffer (the real one held 512 bytes)."""
SMASH_BUFFER = 64
"""int: Size of the buffer in :func:`smash_target`."""

_FRAME = 6  # argc slot, return address and canary slot above a buffer
_SHELLCODE = 11
_BINSH = b"/bin/sh\x00"
_MAX_JITTER = 200


def monitor_target(bounds_checked: bool = False) -> Program:
    """Return Anderson's monitor: it copies as many bytes as the user asks for.

    Input is one length byte followed by the data. The data lands in an 8-byte
    buffer directly in front of a ``privileged`` flag; when the flag is set
    afterwards, the monitor runs ``SHELL "supervisor"``.

    Parameters
    ----------
    bounds_checked : bool, optional
        Refuse lengths over 8, the fix Anderson called for.

    Returns
    -------
    Program
        The toy monitor.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.monitor_target(), bytes([2]) + b"hi").output
    b'done\\n'
    """
    if type(bounds_checked) is not bool:
        raise TypeError("bounds_checked must be a bool")
    check = (
        """
    MOV r3, r1
    MOVI r2, 9
    LT r3, r2
    JZ r3, refuse
"""
        if bounds_checked
        else ""
    )
    return assemble(
        f"""
main:
    MOVI r0, length
    MOVI r1, 1
    READ r0, r1
    MOVI r0, length
    LDB r1, r0
{check}
    MOVI r0, buffer
    READ r0, r1
    MOVI r0, privileged
    LDB r1, r0
    JZ r1, done
    MOVI r0, granted
    SHELL r0
done:
    MOVI r0, done_msg
    MOVI r1, 5
    WRITE r0, r1
    HALT
refuse:
    MOVI r0, refused_msg
    MOVI r1, 8
    WRITE r0, r1
    HALT
.data
length: .byte 0
buffer: .zero 8
privileged: .byte 0
granted: .string "supervisor"
done_msg: .string "done\\n"
refused_msg: .string "refused\\n"
"""
    )


def anderson_overflow(bounds_checked: bool = False) -> VMResult:
    """Ask the monitor for 9 bytes so the ninth sets its privileged flag.

    Parameters
    ----------
    bounds_checked : bool, optional
        Attack the fixed monitor instead.

    Returns
    -------
    VMResult
        ``outcome == "shell"`` when the overflow worked.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.anderson_overflow().shell_command
    b'supervisor'
    >>> software.anderson_overflow(bounds_checked=True).output
    b'refused\\n'
    """
    program = monitor_target(bounds_checked)
    return run(program, bytes([9]) + b"A" * 8 + b"\x01")


def _echo_target(size: int, prefix: str) -> Program:
    return assemble(
        f"""
main:
    CANARY
    ALLOC {size}
    GETSP r0
    GETS r0
    GETSP r0
    PUSH r0
    MOVI r0, fmt
    PRINTF r0
    POP r0
    FREE {size}
    CHECK
    RET
.data
fmt: .string "{prefix}%s\\n"
"""
    )


def fingerd_target() -> Program:
    """Return the toy finger daemon: it reads a request with ``GETS``.

    ``main`` keeps a :data:`FINGERD_BUFFER`-byte buffer on its stack, below a
    canary slot and the return address into libc, and answers
    ``no such user: <request>``.

    Returns
    -------
    Program
        The vulnerable daemon.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.fingerd_target(), b"root\\n").output
    b'no such user: root\\n'
    """
    return _echo_target(FINGERD_BUFFER, "no such user: ")


def smash_target() -> Program:
    """Return a toy utility with a :data:`SMASH_BUFFER`-byte ``GETS`` buffer.

    Returns
    -------
    Program
        The vulnerable utility; it echoes ``hello, <line>``.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.smash_target(), b"world\\n").output
    b'hello, world\\n'
    """
    return _echo_target(SMASH_BUFFER, "hello, ")


def shellcode(buffer_size: int, offset: int) -> bytes:
    """Position-independent toy shellcode that runs ``SHELL "/bin/sh"``.

    After the hijacked ``RET`` the stack pointer sits just above the
    overwritten return address, a fixed distance from the shellcode wherever
    the stack is. The code reads it with ``GETSP`` and subtracts that distance
    to find its own string, the toy version of Aleph One's ``jmp``/``call``
    trick.

    Parameters
    ----------
    buffer_size : int
        Size of the buffer that will hold it.
    offset : int
        Where in the buffer it starts.

    Returns
    -------
    bytes
        19 bytes: ``GETSP r0; MOVI r1, d; SUB r0, r1; SHELL r0`` and the string.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> len(software.shellcode(64, 0))
    19
    """
    _validation.integer(buffer_size, "buffer_size", 1)
    _validation.integer(offset, "offset")
    if offset + _SHELLCODE + len(_BINSH) > buffer_size:
        raise ValueError("the shellcode does not fit in the buffer at that offset")
    distance = buffer_size + 4 - offset - _SHELLCODE
    return (
        bytes([0x14, 0, 0x02, 1])
        + distance.to_bytes(2, "little")
        + bytes([0x05, 0, 1, 0x1C, 0])
        + _BINSH
    )


def _buffer_address(size: int) -> int:
    return STACK_TOP - _FRAME - size


def _smash_payload(size: int, sled: int, target: int) -> bytes:
    body = b"\x90" * sled + shellcode(size, sled)
    return body.ljust(size + 2, b"A") + target.to_bytes(2, "little") + b"\n"


def fingerd_attack(mitigations: Mitigations | None = None, seed: int = DEFAULT_SEED) -> VMResult:
    """Overflow the toy fingerd with code and a return address pointing at it.

    The attacker computes the buffer's address on an identical machine with no
    ASLR, as the 1988 worm did for the VAX ``fingerd``.

    Parameters
    ----------
    mitigations : Mitigations, optional
        Defences of the target; each of canary, W^X, CFI and ASLR stops it.
    seed : int, optional
        Seed of the target's canary and layout.

    Returns
    -------
    VMResult
        ``outcome == "shell"`` when the injected code ran.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.fingerd_attack().outcome
    'shell'
    >>> software.fingerd_attack(software.Mitigations(wx=True)).mitigation
    'wx'
    """
    payload = _smash_payload(FINGERD_BUFFER, 0, _buffer_address(FINGERD_BUFFER))
    return run(fingerd_target(), payload, mitigations, seed)


def stack_smash(
    sled_length: int = 16, jitter: int = 32, trials: int = 100, seed: int = DEFAULT_SEED
) -> SmashResult:
    """Smash :func:`smash_target` repeatedly with a NOP sled and a fixed guess.

    Each trial draws an environment size ``d`` uniformly from ``0..jitter``,
    which moves the buffer down by ``d`` bytes. The return address is the
    buffer's address for ``d = 0``, so it lands ``d`` bytes into the payload and
    reaches ``SHELL "/bin/sh"`` exactly when ``d <= sled_length``.

    Parameters
    ----------
    sled_length : int, optional
        NOPs before the shellcode, at most 45.
    jitter : int, optional
        Largest environment size, at most 200.
    trials : int, optional
        Number of attempts.
    seed : int, optional
        Seed of the environment sizes.

    Returns
    -------
    SmashResult
        Observed and expected success rates.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> result = software.stack_smash(sled_length=16, jitter=31, trials=50)
    >>> result.expected_rate
    0.53125
    """
    _validation.integer(sled_length, "sled_length")
    _validation.integer(jitter, "jitter")
    _validation.integer(trials, "trials", 1)
    _validation.seed(seed)
    longest = SMASH_BUFFER - _SHELLCODE - len(_BINSH)
    if sled_length > longest:
        raise ValueError(f"sled_length must be at most {longest}")
    if jitter > _MAX_JITTER:
        raise ValueError(f"jitter must be at most {_MAX_JITTER}")
    rng = random.Random(seed)
    target = _buffer_address(SMASH_BUFFER)
    payload = _smash_payload(SMASH_BUFFER, sled_length, target)
    program = smash_target()
    sizes = tuple(rng.randint(0, jitter) for _ in range(trials))
    successes = sum(
        run(program, payload, seed=seed, environment=b"X" * d).shell_command == _BINSH[:-1]
        for d in sizes
    )
    return SmashResult(
        sled_length=sled_length,
        jitter=jitter,
        trials=trials,
        successes=successes,
        success_rate=successes / trials,
        expected_rate=(min(sled_length, jitter) + 1) / (jitter + 1),
        environment_sizes=sizes,
        target_address=target,
    )
