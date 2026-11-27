"""Format-string bugs: reading the stack with %x and writing memory with %n."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software


def test_the_target_echoes_ordinary_input():
    result = software.run(software.format_string_target(), b"hi there")
    assert result.output == b"hi there" and result.outcome == "exit"


def test_the_first_slots_are_the_buffer_itself():
    # "%1$x" is the first word of the buffer: the bytes "%1" read little-endian.
    assert software.format_string_leak(1) == int.from_bytes(b"%1", "little")


@settings(max_examples=25, deadline=None)
@given(st.integers(0, 2**16))
def test_slot_25_leaks_the_canary(seed):
    canary = software.Mitigations(canary=True)
    layout = software.run(software.format_string_target(), mitigations=canary, seed=seed).layout
    assert software.format_string_leak(software.CANARY_SLOT, canary, seed) == layout.canary


def test_slot_26_leaks_the_return_address_and_so_libc():
    aslr = software.Mitigations(aslr_bits=8)
    layout = software.run(software.format_string_target(), mitigations=aslr, seed=9).layout
    leaked = software.format_string_leak(software.CANARY_SLOT + 1, aslr, seed=9)
    assert leaked - software.toy_libc().address("_start") - 5 == layout.libc_base - 0x4000


def test_percent_n_writes_the_admin_flag_under_every_mitigation():
    everything = software.Mitigations(canary=True, wx=True, aslr_bits=8, cfi=True)
    result = software.format_string_write(everything)
    assert (result.outcome, result.shell_command) == ("shell", b"admin")
    assert software.run(software.format_string_target(), b"AB").shell_command is None


def test_a_constant_format_string_fixes_it():
    fixed = software.format_string_write(patched=True)
    assert fixed.shell_command is None and fixed.output.startswith(b"AB%4$n")
    assert software.run(software.format_string_target(True), b"%x%%").output == b"%x%%"


def test_format_string_inputs_are_validated():
    with pytest.raises(ValueError, match="position must be an integer >= 1"):
        software.format_string_leak(0)
    with pytest.raises(ValueError, match="position must be at most 99"):
        software.format_string_leak(100)
    with pytest.raises(TypeError, match="patched must be a bool"):
        software.format_string_target("no")
