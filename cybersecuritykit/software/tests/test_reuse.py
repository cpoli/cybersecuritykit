"""Code reuse: return-into-libc, gadgets, return-oriented programming and CFI."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software

WX = software.Mitigations(wx=True)
CFI = software.Mitigations(cfi=True)


def test_return_into_libc_calls_system_with_binsh():
    result = software.return_into_libc()
    assert (result.outcome, result.shell_command) == ("shell", b"/bin/sh")


def test_return_into_libc_survives_a_non_executable_stack():
    assert software.fingerd_attack(WX).mitigation == "wx"
    assert software.return_into_libc(WX).shell_command == b"/bin/sh"


@pytest.mark.parametrize(
    ("mitigations", "mitigation"),
    [(software.Mitigations(canary=True), "canary"), (CFI, "cfi")],
)
def test_canaries_and_cfi_stop_return_into_libc(mitigations, mitigation):
    assert software.return_into_libc(mitigations).mitigation == mitigation


def test_a_wrong_libc_guess_misses():
    aslr = software.Mitigations(wx=True, aslr_bits=4)
    layout = software.run(software.fingerd_target(), mitigations=aslr, seed=11).layout
    hit = software.return_into_libc(aslr, seed=11, libc_base=layout.libc_base)
    assert hit.shell_command == b"/bin/sh"
    miss = software.return_into_libc(aslr, seed=11, libc_base=layout.libc_base ^ 0x10)
    assert miss.shell_command != b"/bin/sh"


def test_gadgets_end_in_ret_and_include_the_intended_ones():
    libc = software.toy_libc()
    gadgets = software.find_gadgets(libc)
    assert all(g.instructions[-1].mnemonic == "RET" for g in gadgets)
    texts = {g.text for g in gadgets}
    assert "POP r1; POP r0; RET" in texts and "ADD r0, r1; RET" in texts
    assert all(len(g.instructions) <= 3 for g in gadgets)


def test_decoding_from_every_byte_finds_unintended_gadgets():
    # A RET hidden in an immediate is a gadget the compiler never wrote.
    program = software.assemble("main: MOVI r0, 0x1301\n HALT")
    starts = {i.address for i in software.disassemble(program)}
    gadgets = software.find_gadgets(program, max_instructions=2)
    assert [g.address for g in gadgets] == [0x1003]
    assert gadgets[0].address not in starts
    assert gadgets[0].text == "RET"


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=32), st.integers(1, 4))
def test_every_gadget_is_a_straight_line_ending_in_ret(code, length):
    program = software.Program(code, b"", 0x1000, 0x3000, ())
    for gadget in software.find_gadgets(program, length):
        assert gadget.instructions[-1].mnemonic == "RET"
        assert len(gadget.instructions) <= length
        assert all(
            i.mnemonic not in {"JMP", "JZ", "JNZ", "CALL", "CALLR", "RET"}
            for i in gadget.instructions[:-1]
        )


def test_rop_chain_computes_the_argument_and_reaches_shell():
    result = software.rop_attack(WX)
    assert (result.outcome, result.shell_command) == ("shell", b"/bin/sh")
    assert len(software.rop_chain()) == 10
    assert software.rop_attack(CFI).mitigation == "cfi"


def test_function_pointer_overwrite_and_coarse_cfi():
    normal = software.run(software.function_pointer_target(), b"guest\n")
    assert normal.output == b"hello\n"
    assert software.function_pointer_attack("shell_call").shell_command == b"/bin/sh"
    assert software.function_pointer_attack("shell_call", CFI).mitigation == "cfi"
    # Any ENTRY label is a legal target, so a call to system still goes through.
    assert software.function_pointer_attack("system", CFI).shell_command == b"/bin/sh"


def test_reuse_inputs_are_validated():
    with pytest.raises(ValueError, match="max_instructions must be an integer >= 1"):
        software.find_gadgets(software.toy_libc(), 0)
    with pytest.raises(TypeError, match="program must be a Program"):
        software.find_gadgets(b"\x13")
    with pytest.raises(ValueError, match="target must be 'system' or 'shell_call'"):
        software.function_pointer_attack("main")
    with pytest.raises(ValueError, match="libc_base must be a multiple of 16"):
        software.return_into_libc(libc_base=0x4001)
