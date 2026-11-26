"""Models and algorithms for :mod:`cybersecuritykit.software`."""

from cybersecuritykit.software.systems.aslr import (
    aslr_brute_force,
    expected_attempts,
)
from cybersecuritykit.software.systems.format_string import (
    CANARY_SLOT,
    FORMAT_BUFFER,
    format_string_leak,
    format_string_target,
    format_string_write,
)
from cybersecuritykit.software.systems.fuzzing import (
    coverage_fuzz,
    magic_target,
    random_fuzz,
)
from cybersecuritykit.software.systems.heartbleed import (
    HEARTBLEED_MAX,
    RECORD_SIZE,
    heartbleed,
    heartbleed_secret,
    heartbleed_target,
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
from cybersecuritykit.software.systems.symbolic import (
    concolic_test,
    dart_target,
    symbolic_execute,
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
    "CANARY_SLOT",
    "concolic_test",
    "coverage_fuzz",
    "dart_target",
    "DATA_BASE",
    "disassemble",
    "expected_attempts",
    "find_gadgets",
    "fingerd_attack",
    "FINGERD_BUFFER",
    "fingerd_target",
    "FORMAT_BUFFER",
    "format_string_leak",
    "format_string_target",
    "format_string_write",
    "function_pointer_attack",
    "function_pointer_target",
    "heartbleed",
    "HEARTBLEED_MAX",
    "heartbleed_secret",
    "heartbleed_target",
    "LIBC_BASE",
    "magic_target",
    "memory_map",
    "monitor_target",
    "NAME_BUFFER",
    "OPCODES",
    "random_fuzz",
    "RECORD_SIZE",
    "return_into_libc",
    "rop_attack",
    "rop_chain",
    "run",
    "shellcode",
    "SMASH_BUFFER",
    "smash_target",
    "stack_smash",
    "STACK_TOP",
    "symbolic_execute",
    "TEXT_BASE",
    "toy_libc",
]
