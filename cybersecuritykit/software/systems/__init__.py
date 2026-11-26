"""Models and algorithms for :mod:`cybersecuritykit.software`."""

from cybersecuritykit.software.systems.aslr import (
    aslr_brute_force,
    expected_attempts,
)
from cybersecuritykit.software.systems.overflow import (
    FINGERD_BUFFER,
    SMASH_BUFFER,
    anderson_overflow,
    fingerd_attack,
    fingerd_target,
    monitor_target,
    shellcode,
    smash_target,
    stack_smash,
)
from cybersecuritykit.software.systems.reuse import (
    NAME_BUFFER,
    find_gadgets,
    function_pointer_attack,
    function_pointer_target,
    return_into_libc,
    rop_attack,
    rop_chain,
)
from cybersecuritykit.software.systems.vm import (
    DATA_BASE,
    LIBC_BASE,
    OPCODES,
    STACK_TOP,
    TEXT_BASE,
    assemble,
    disassemble,
    memory_map,
    run,
    toy_libc,
)

__all__: list[str] = [
    "anderson_overflow",
    "aslr_brute_force",
    "assemble",
    "DATA_BASE",
    "disassemble",
    "expected_attempts",
    "find_gadgets",
    "fingerd_attack",
    "FINGERD_BUFFER",
    "fingerd_target",
    "function_pointer_attack",
    "function_pointer_target",
    "LIBC_BASE",
    "memory_map",
    "monitor_target",
    "NAME_BUFFER",
    "OPCODES",
    "return_into_libc",
    "rop_attack",
    "rop_chain",
    "run",
    "shellcode",
    "SMASH_BUFFER",
    "smash_target",
    "stack_smash",
    "STACK_TOP",
    "TEXT_BASE",
    "toy_libc",
]
