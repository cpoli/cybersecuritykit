"""Format-string bugs: user input used as the format of ``printf``.

In 1999-2000 a run of ``wu-ftpd`` and ``rpc.statd`` advisories showed that
``printf(buf)`` is not a cosmetic slip: ``printf`` takes its arguments from
the stack, so ``%x`` directives in ``buf`` read the caller's frame (canaries,
return addresses, hence ASLR offsets), and ``%n``, which stores the number of
characters printed so far through a pointer argument, writes memory
(Newsham, "Format String Attacks", Guardent, 2000; scut/team teso,
"Exploiting Format String Vulnerabilities", 2001). With ``%N$`` positional
arguments the attacker picks any stack slot, including the buffer itself,
where they can plant the pointer that ``%n`` writes through.

The toy ``PRINTF`` supports ``%x``, ``%s``, ``%n``, ``%%``, widths and ``%N$``.
"""

from __future__ import annotations

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import Mitigations, Program, VMResult
from cybersecuritykit.software.systems.vm import assemble, run

__all__: list[str] = [
    "CANARY_SLOT",
    "FORMAT_BUFFER",
    "format_string_leak",
    "format_string_target",
    "format_string_write",
]

FORMAT_BUFFER = 48
"""int: Size of the buffer in :func:`format_string_target`."""
CANARY_SLOT = FORMAT_BUFFER // 2 + 1
"""int: The ``%N$x`` position of the canary; the return address is the next one."""

_MAX_POSITION = 99


def format_string_target(patched: bool = False) -> Program:
    """Return a program that echoes its input with ``PRINTF`` and guards an admin flag.

    ``main`` reads up to 47 bytes into a :data:`FORMAT_BUFFER`-byte stack
    buffer below the canary and return address, prints it, then runs
    ``SHELL "admin"`` if the word ``admin`` in its data is nonzero. Nothing
    in the program ever sets it.

    Parameters
    ----------
    patched : bool, optional
        Print with the constant format ``"%s"`` instead of ``PRINTF buf``.

    Returns
    -------
    Program
        The toy program.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.format_string_target(), b"%x.%x").output
    b'7825.252e'
    """
    if type(patched) is not bool:
        raise TypeError("patched must be a bool")
    output = (
        """
    PUSH r0
    MOVI r0, plain
    PRINTF r0
    POP r0
"""
        if patched
        else """
    PRINTF r0
"""
    )
    return assemble(
        f"""
main:
    CANARY
    ALLOC {FORMAT_BUFFER}
    GETSP r0
    MOVI r1, {FORMAT_BUFFER - 1}
    READ r0, r1
    GETSP r0
{output}
    MOVI r0, admin
    LDW r1, r0
    JZ r1, done
    MOVI r0, granted
    SHELL r0
done:
    FREE {FORMAT_BUFFER}
    CHECK
    RET
.data
admin: .word 0
granted: .string "admin"
plain: .string "%s"
"""
    )


def format_string_leak(
    position: int, mitigations: Mitigations | None = None, seed: int = DEFAULT_SEED
) -> int:
    """Read stack slot ``position`` by sending ``%<position>$x``.

    Slot 1 is the first word of the buffer, :data:`CANARY_SLOT` the canary and
    ``CANARY_SLOT + 1`` the return address into libc.

    Parameters
    ----------
    position : int
        Stack slot, 1 to 99.
    mitigations : Mitigations, optional
        Defences of the target; none of them stop the read.
    seed : int, optional
        Seed of the target's canary and layout.

    Returns
    -------
    int
        The 16-bit word printed.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> hex(software.format_string_leak(software.CANARY_SLOT + 1))
    '0x4005'
    """
    _validation.integer(position, "position", 1)
    if position > _MAX_POSITION:
        raise ValueError(f"position must be at most {_MAX_POSITION}")
    result = run(format_string_target(), f"%{position}$x".encode(), mitigations, seed)
    return int(result.output, 16)


def format_string_write(
    mitigations: Mitigations | None = None, seed: int = DEFAULT_SEED, patched: bool = False
) -> VMResult:
    """Set the admin flag with ``%n``: send ``AB%4$n`` followed by its address.

    Two characters are printed before ``%4$n``, which writes 2 through stack
    slot 4, the buffer bytes 6-7 that hold ``admin``'s address.

    Parameters
    ----------
    mitigations : Mitigations, optional
        Defences of the target; none of them stop a data-only write.
    seed : int, optional
        Seed of the target's canary and layout.
    patched : bool, optional
        Attack the fixed program instead.

    Returns
    -------
    VMResult
        ``shell_command == b"admin"`` when the write landed.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.format_string_write().shell_command
    b'admin'
    """
    program = format_string_target(patched)
    payload = b"AB%4$n" + program.address("admin").to_bytes(2, "little")
    return run(program, payload, mitigations, seed)
