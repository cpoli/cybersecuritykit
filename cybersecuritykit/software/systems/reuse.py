"""Code reuse on the toy VM: return-into-libc, ROP gadgets and control-flow integrity.

A non-executable stack stops injected code, not reused code. Solar Designer's
1997 Bugtraq post "Getting around non-executable stack (and fix)" returned
from a smashed frame straight into libc's ``system`` with a pointer to
``"/bin/sh"`` placed where ``system`` expects its argument. Shacham ("The
Geometry of Innocent Flesh on the Bone", CCS 2007, doi:10.1145/1315245.1315313)
generalized this: short instruction sequences ending in ``ret``, found by
decoding from every byte offset, chain into arbitrary computation. Abadi,
Budiu, Erlingsson and Ligatti's control-flow integrity (CCS 2005,
doi:10.1145/1102120.1102165) checks each indirect transfer against the
program's control-flow graph; the VM's ``cfi`` mitigation is a shadow stack
for returns plus a coarse rule for indirect calls (any ``ENTRY``), and the
coarse rule is exactly what a call to ``system`` slips through.

Everything here runs on the package's toy VM against its toy libc.
"""

from __future__ import annotations

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import Gadget, Instruction, Mitigations, Program, VMResult
from cybersecuritykit.software.systems.overflow import FINGERD_BUFFER, fingerd_target
from cybersecuritykit.software.systems.vm import LIBC_BASE, _decode, assemble, run, toy_libc

__all__: list[str] = [
    "NAME_BUFFER",
    "find_gadgets",
    "function_pointer_attack",
    "function_pointer_target",
    "return_into_libc",
    "rop_attack",
    "rop_chain",
]

NAME_BUFFER = 16
"""int: Size of the name buffer in :func:`function_pointer_target`."""

_STOPS = {"HALT", "ABORT", "SHELL", "JMP", "JZ", "JNZ", "CALL", "CALLR"}
_FILLER = b"A" * (FINGERD_BUFFER + 2)  # the buffer and the canary slot


def _word(value: int) -> bytes:
    return value.to_bytes(2, "little")


def _libc(libc_base: int) -> Program:
    libc = toy_libc(libc_base)
    if libc_base % 16:
        raise ValueError("libc_base must be a multiple of 16")
    return libc


def return_into_libc(
    mitigations: Mitigations | None = None,
    seed: int = DEFAULT_SEED,
    libc_base: int = LIBC_BASE,
) -> VMResult:
    """Return from the toy fingerd into ``system("/bin/sh")``.

    The request fills the buffer and canary slot, replaces the return address
    with ``system``, then supplies a fake return address and a pointer to
    libc's ``"/bin/sh"``. No byte of it is executed, so W^X does not help.

    Parameters
    ----------
    mitigations : Mitigations, optional
        Defences of the target; the canary and CFI stop it, ASLR makes
        ``libc_base`` a guess.
    seed : int, optional
        Seed of the target's canary and layout.
    libc_base : int, optional
        Where the attacker believes libc is loaded.

    Returns
    -------
    VMResult
        ``shell_command == b"/bin/sh"`` when the attack worked.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.return_into_libc(software.Mitigations(wx=True)).shell_command
    b'/bin/sh'
    """
    libc = _libc(libc_base)
    payload = (
        _FILLER
        + _word(libc.address("system"))
        + _word(0x4141)
        + _word(libc.address("binsh"))
        + b"\n"
    )
    return run(fingerd_target(), payload, mitigations, seed)


def find_gadgets(program: Program, max_instructions: int = 3) -> tuple[Gadget, ...]:
    """Find every ``RET``-terminated sequence, decoding from every byte.

    A start address need not be an instruction boundary of the program: an
    immediate operand that happens to contain ``0x13`` is a ``RET`` too.
    Sequences stop at bytes that do not decode and at other control transfers
    or instructions that end execution.

    Parameters
    ----------
    program : Program
        Code to scan, such as :func:`~cybersecuritykit.software.systems.vm.toy_libc`.
    max_instructions : int, optional
        Longest gadget, ``RET`` included.

    Returns
    -------
    tuple of Gadget
        Ordered by address.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> [g.text for g in software.find_gadgets(software.toy_libc(), 2)]
    ['POP r0; RET', 'RET', 'ADD r0, r1; RET', 'RET']
    """
    if not isinstance(program, Program):
        raise TypeError("program must be a Program")
    _validation.integer(max_instructions, "max_instructions", 1)
    memory = bytes(program.text_base) + program.text
    gadgets: list[Gadget] = []
    for start in range(program.text_base, len(memory)):
        sequence: list[Instruction] = []
        address = start
        while len(sequence) < max_instructions:
            instruction = _decode(memory, address)
            if instruction is None or instruction.mnemonic in _STOPS:
                break
            sequence.append(instruction)
            if instruction.mnemonic == "RET":
                text = "; ".join(i.text for i in sequence)
                gadgets.append(Gadget(start, tuple(sequence), text))
                break
            address += instruction.size
    return tuple(gadgets)


def rop_chain(libc_base: int = LIBC_BASE) -> bytes:
    """Return a five-word chain that computes ``"/bin/sh"``'s address and runs it.

    ``pop_pop_ret`` loads ``0x100`` and ``binsh - 0x100``; ``add_ret`` adds
    them; the last return lands on ``SHELL r0`` inside ``system``.

    Parameters
    ----------
    libc_base : int, optional
        Where libc is loaded.

    Returns
    -------
    bytes
        Ten bytes to place over the return address.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.rop_chain().hex()
    '154000011e3f1a401340'
    """
    libc = _libc(libc_base)
    return b"".join(
        _word(w)
        for w in (
            libc.address("pop_pop_ret"),
            0x0100,
            libc.address("binsh") - 0x0100,
            libc.address("add_ret"),
            libc.address("shell_call"),
        )
    )


def rop_attack(mitigations: Mitigations | None = None, seed: int = DEFAULT_SEED) -> VMResult:
    """Smash the toy fingerd with :func:`rop_chain` over its return address.

    Parameters
    ----------
    mitigations : Mitigations, optional
        Defences of the target; W^X does not stop it, the canary and CFI do.
    seed : int, optional
        Seed of the target's canary and layout.

    Returns
    -------
    VMResult
        ``shell_command == b"/bin/sh"`` when the chain ran.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.rop_attack(software.Mitigations(cfi=True)).mitigation
    'cfi'
    """
    return run(fingerd_target(), _FILLER + rop_chain() + b"\n", mitigations, seed)


def function_pointer_target() -> Program:
    """Return a program that reads a name next to a function pointer and calls it.

    ``main`` reads a line into a :data:`NAME_BUFFER`-byte buffer directly in
    front of ``handler``, then calls ``handler(name)``. ``handler`` normally
    points at ``greet``, which prints ``hello``.

    Returns
    -------
    Program
        The vulnerable program.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.run(software.function_pointer_target(), b"guest\\n").output
    b'hello\\n'
    """
    return assemble(
        f"""
main:
    MOVI r0, name
    GETS r0
    PUSH r0
    MOVI r1, handler
    LDW r1, r1
    CALLR r1
    POP r0
    RET
greet:
    ENTRY
    MOVI r0, hello
    MOVI r1, 6
    WRITE r0, r1
    RET
.data
name: .zero {NAME_BUFFER}
handler: .word greet
pad: .zero 2
hello: .string "hello\\n"
"""
    )


def function_pointer_attack(
    target: str = "system", mitigations: Mitigations | None = None, seed: int = DEFAULT_SEED
) -> VMResult:
    """Overwrite ``handler`` with a libc address and pass ``"/bin/sh"`` as the name.

    Parameters
    ----------
    target : {"system", "shell_call"}, optional
        ``system`` begins with ``ENTRY`` and so passes the VM's coarse CFI
        check for indirect calls; ``shell_call`` is mid-function and does not.
    mitigations : Mitigations, optional
        Defences of the target.
    seed : int, optional
        Seed of the target's canary and layout.

    Returns
    -------
    VMResult
        ``shell_command == b"/bin/sh"`` when the call was hijacked.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> cfi = software.Mitigations(cfi=True)
    >>> software.function_pointer_attack("system", cfi).shell_command
    b'/bin/sh'
    """
    if target not in ("system", "shell_call"):
        raise ValueError("target must be 'system' or 'shell_call'")
    name = b"/bin/sh\x00".ljust(NAME_BUFFER, b"A")
    payload = name + _word(toy_libc().address(target)) + b"\n"
    return run(function_pointer_target(), payload, mitigations, seed)
