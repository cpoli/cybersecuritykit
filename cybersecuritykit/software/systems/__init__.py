"""Models and algorithms for :mod:`cybersecuritykit.software`."""

from cybersecuritykit.software.systems.overflow import (
    anderson_overflow,
    fingerd_attack,
    FINGERD_BUFFER,
    fingerd_target,
    monitor_target,
    shellcode,
    SMASH_BUFFER,
    smash_target,
    stack_smash,
)
from cybersecuritykit.software.systems.vm import (
    assemble,
    DATA_BASE,
    disassemble,
    LIBC_BASE,
    memory_map,
    OPCODES,
    run,
    STACK_TOP,
    TEXT_BASE,
    toy_libc,
)

__all__: list[str] = [
    "anderson_overflow",
    "assemble",
    "DATA_BASE",
    "disassemble",
    "fingerd_attack",
    "FINGERD_BUFFER",
    "fingerd_target",
    "LIBC_BASE",
    "memory_map",
    "monitor_target",
    "OPCODES",
    "run",
    "shellcode",
    "SMASH_BUFFER",
    "smash_target",
    "stack_smash",
    "STACK_TOP",
    "TEXT_BASE",
    "toy_libc",
]
