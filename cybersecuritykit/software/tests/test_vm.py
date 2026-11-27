"""The toy VM: assembler, execution, faults and the closed instruction set."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software

HELLO = """
.text
main:
    MOVI r0, message
    MOVI r1, 6
    WRITE r0, r1
    HALT
.data
message: .string "hello\\n"
"""


def run(source, stdin=b"", **kwargs):
    return software.run(software.assemble(source), stdin, **kwargs)


def test_a_program_writes_to_its_output_tape_and_exits():
    result = software.run(software.assemble(HELLO))
    assert result.outcome == "exit"
    assert result.output == b"hello\n"
    assert result.mitigation is None
    assert not result.crashed


def test_arithmetic_wraps_at_sixteen_bits():
    result = run(
        """
        main:
            MOVI r0, 0xFFFF
            MOVI r1, 2
            ADD r0, r1        ; 1
            MOVI r2, 0
            SUB r2, r1        ; 0xFFFE
            MOVI r3, 5
            LT r1, r3         ; 2 < 5 -> 1
            MOV r3, r0
            MOVI r0, out
            STW r0, r2
            MOVI r0, out2
            STB r0, r1
            MOVI r0, out3
            STB r0, r3
            MOVI r0, out
            LDW r1, r0
            MOVI r0, out
            MOVI r2, 4
            WRITE r0, r2
            HALT
        .data
        out: .word 0
        out2: .byte 0
        out3: .byte 0
        """
    )
    assert result.output == bytes([0xFE, 0xFF, 1, 1])


def test_loops_calls_and_branches_record_edge_coverage():
    program = software.assemble(
        """
        main:
            MOVI r0, 3
            MOVI r1, 1
        loop:
            CALL tick
            SUB r0, r1
        branch:
            JNZ r0, loop
            JZ r1, end        ; not taken
            JZ r0, done
            ABORT
        done:
            JMP end
        end:
            HALT
        tick:
            NOP
            RET
        """
    )
    result = software.run(program)
    assert result.outcome == "exit"
    # The loop's back edge and its fall-through are two different edges.
    loop = [edge for edge in result.coverage if edge[0] == program.address("branch")]
    assert len(loop) == 2


def test_the_stack_holds_a_return_address_into_libc():
    program = software.assemble(
        """
        main:
            GETSP r0
            MOVI r1, 2
            WRITE r0, r1
            POP r2
            PUSH r2
            RET
        """
    )
    result = software.run(program)
    libc = software.toy_libc()
    assert int.from_bytes(result.output, "little") == libc.address("_start") + 5
    assert result.outcome == "exit"


def test_alloc_and_free_move_the_stack_pointer():
    result = run(
        """
        main:
            GETSP r0
            ALLOC 6
            GETSP r1
            FREE 6
            GETSP r2
            SUB r0, r1
            SUB r2, r1
            MOVI r1, out
            STB r1, r0
            MOVI r1, out2
            STB r1, r2
            MOVI r0, out
            MOVI r1, 2
            WRITE r0, r1
            HALT
        .data
        out: .byte 0
        out2: .byte 0
        """
    )
    assert result.output == bytes([6, 6])


def test_gets_reads_a_line_without_any_bound():
    source = """
        main:
            MOVI r0, line
            GETS r0
            MOVI r0, line
            MOVI r1, 8
            WRITE r0, r1
            MOVI r0, line
            GETS r0
            MOVI r0, line
            MOVI r1, 3
            WRITE r0, r1
            HALT
        .data
        line: .zero 4
        after: .zero 8
        """
    result = run(source, b"ABCDEFG\nxy")
    # Seven bytes and a NUL land in a four-byte buffer and spill into ``after``.
    assert result.output == b"ABCDEFG\x00" + b"xy\x00"


def test_read_is_bounded_and_reports_the_count():
    result = run(
        """
        main:
            MOVI r0, buffer
            MOVI r1, 4
            READ r0, r1
            MOVI r0, buffer
            WRITE r0, r1
            MOVI r0, buffer
            MOVI r1, 4
            READ r0, r1
            MOVI r0, buffer
            WRITE r0, r1
            HALT
        .data
        buffer: .zero 4
        """,
        b"abcdef",
    )
    assert result.output == b"abcdef"


def test_printf_formats_its_stack_arguments():
    program = software.assemble(
        """
        main:
            MOVI r0, name
            PUSH r0
            MOVI r0, 0x2a
            PUSH r0
            MOVI r0, fmt
            PRINTF r0
            HALT
        .data
        fmt: .string "%x|%6x|%2$s|%1$x|100%%|%q|%"
        name: .string "toy"
        """
    )
    name = b"%6x" % program.address("name")
    assert software.run(program).output == b"002a|" + name + b"|toy|002a|100%|%q|%"


def test_printf_percent_n_writes_the_count_so_far():
    result = run(
        """
        main:
            MOVI r0, counter
            PUSH r0
            MOVI r0, fmt
            PRINTF r0
            MOVI r0, counter
            MOVI r1, 2
            WRITE r0, r1
            HALT
        .data
        fmt: .string "abc%n"
        counter: .word 0
        """
    )
    assert result.output == b"abc" + (3).to_bytes(2, "little")


def test_shell_records_its_argument_and_stops():
    result = run('main: MOVI r0, cmd\n SHELL r0\n ABORT\n.data\ncmd: .string "/bin/sh"')
    assert result.outcome == "shell"
    assert result.shell_command == b"/bin/sh"


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("main: MOVI r0, 0\n LDB r1, r0\n HALT", "segmentation fault: read at 0x0000"),
        ("main: MOVI r0, 0xF000\n STB r0, r0\n HALT", "segmentation fault: write at 0xf000"),
        ("main: MOVI r0, 0xFFFF\n LDW r1, r0\n HALT", "segmentation fault: read at 0xffff"),
        ("main: JMP 0x0200", "segmentation fault: execute at 0x0200"),
        ("main: .byte 0x00", "illegal instruction 0x00 at 0x1000"),
        ("main: .byte 0x0A", "illegal instruction 0x0a at 0x1000"),
        ("main: .byte 0x02, 0x07, 0, 0", "illegal instruction 0x02 at 0x1000"),
    ],
)
def test_bad_accesses_fault(source, reason):
    result = run(source)
    assert result.outcome == "fault"
    assert result.reason == reason
    assert result.crashed


def test_abort_is_a_crash_and_loops_time_out():
    assert run("main: ABORT").outcome == "abort"
    result = run("main: JMP main", max_steps=50)
    assert result.outcome == "timeout"
    assert result.steps == 50


def test_wx_stops_execution_of_data_and_writes_to_code():
    execute_data = "main: MOVI r0, code\n CALLR r0\n.data\ncode: .byte 0x01"
    assert run(execute_data).outcome == "exit"
    result = run(execute_data, mitigations=software.Mitigations(wx=True))
    assert (result.outcome, result.mitigation) == ("fault", "wx")
    patch = "main: MOVI r0, main\n MOVI r1, 1\n STB r0, r1\n HALT"
    assert run(patch, mitigations=software.Mitigations(wx=True)).mitigation == "wx"


def test_canary_detects_a_changed_slot_only_when_on():
    smash = """
        main:
            CANARY
            GETSP r0
            MOVI r1, 7
            STW r0, r1
            CHECK
            HALT
        """
    assert run(smash).outcome == "exit"
    result = run(smash, mitigations=software.Mitigations(canary=True))
    assert (result.outcome, result.mitigation) == ("fault", "canary")
    intact = "main: CANARY\n CHECK\n HALT"
    assert run(intact, mitigations=software.Mitigations(canary=True)).outcome == "exit"


def test_cfi_checks_returns_and_indirect_calls():
    cfi = software.Mitigations(cfi=True)
    good = "main: MOVI r0, f\n CALLR r0\n HALT\nf: ENTRY\n RET"
    assert run(good, mitigations=cfi).outcome == "exit"
    no_entry = "main: MOVI r0, f\n CALLR r0\n HALT\nf: RET"
    assert run(no_entry).outcome == "exit"
    assert run(no_entry, mitigations=cfi).mitigation == "cfi"
    hijack = "main: MOVI r0, end\n PUSH r0\n RET\nend: HALT"
    assert run(hijack).outcome == "exit"
    assert run(hijack, mitigations=cfi).mitigation == "cfi"


def test_the_seed_fixes_the_layout_and_aslr_moves_it():
    program = software.assemble("main: HALT")
    plain = software.run(program, seed=1).layout
    assert (plain.libc_base, plain.stack_top) == (software.LIBC_BASE, software.STACK_TOP)
    aslr = software.Mitigations(aslr_bits=8)
    layouts = {software.run(program, mitigations=aslr, seed=s).layout for s in range(40)}
    assert len({layout.libc_base for layout in layouts}) > 20
    assert (
        software.run(program, mitigations=aslr, seed=3).layout
        == software.run(program, mitigations=aslr, seed=3).layout
    )
    for layout in layouts:
        assert 0x4000 <= layout.libc_base < 0x5000 and layout.libc_base % 16 == 0
        assert 0xDF10 <= layout.stack_top <= 0xEF00 and 1 <= layout.canary < 0x10000


def test_environment_shifts_the_stack_down():
    program = software.assemble(
        "main: GETSP r0\n MOVI r1, sp\n STW r1, r0\n MOVI r2, 2\n WRITE r1, r2\n HALT\n"
        ".data\nsp: .word 0"
    )
    plain = int.from_bytes(software.run(program).output, "little")
    shifted = int.from_bytes(software.run(program, environment=b"X" * 9).output, "little")
    assert plain - shifted == 9


def test_memory_map_lists_regions_and_their_permissions():
    program = software.assemble("main: HALT\n.data\nx: .byte 1")
    regions = software.memory_map(program)
    assert [r.name for r in regions] == ["text", "data", "libc", "stack"]
    assert {r.permissions for r in regions} == {"rwx"}
    assert regions[3].end == 0xF000 > software.STACK_TOP
    moved = software.memory_map(program, software.Mitigations(aslr_bits=4), seed=5)
    assert (
        moved[2].start
        == software.run(
            program, mitigations=software.Mitigations(aslr_bits=4), seed=5
        ).layout.libc_base
    )


def test_disassembly_round_trips_the_text():
    program = software.assemble(HELLO + "\n.text\nextra: JZ r3, extra\n .byte 0x00")
    lines = software.disassemble(program)
    assert [i.mnemonic for i in lines] == ["MOVI", "MOVI", "WRITE", "HALT", "JZ", ".byte"]
    assert lines[4].text == "JZ r3, 0x100c"
    assert sum(i.size for i in lines) == len(program.text)
    truncated = software.Program(b"\x02\x00", b"", 0x1000, 0x3000, (("main", 0x1000),))
    assert [i.text for i in software.disassemble(truncated)] == [".byte 0x02", ".byte 0x00"]


def test_assembler_directives_and_expressions():
    program = software.assemble(
        """
        ; a comment
        main: HALT ; trailing
        .data
        a: b: .byte 1, 0x02, c-a
        c: .word a+1, 0x10 - 2
        .zero 3
        s: .string "a;b"
        """
    )
    assert program.data == bytes([1, 2, 3]) + b"\x01\x30\x0e\x00" + bytes(3) + b"a;b\x00"
    assert program.address("b") == program.address("a") == software.DATA_BASE
    assert ("s", 0x300A) in program.symbols


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("main: SYSCALL r0", "line 1: unknown instruction 'SYSCALL'"),
        ("main: OPEN r0", "unknown instruction 'OPEN'"),
        ("main: MOVI r0", "MOVI takes 2 operand"),
        ("main: PUSH r7", "'r7' is not a register"),
        ("main: JMP nowhere", "unknown label 'nowhere'"),
        ("main: JMP 1 2", "cannot parse"),
        ("main: JMP ?", "cannot parse"),
        ("main:\nmain: HALT", "line 2: duplicate label 'main'"),
        (".data\nx: .string 'x' + 1", "needs a quoted string"),
        (".data\nx: .string 5", "needs a quoted string"),
        (".data\nx: .word", "missing operand"),
    ],
)
def test_assembler_errors_name_the_line(source, message):
    with pytest.raises(ValueError, match=message):
        software.assemble(source)


def test_the_instruction_set_is_closed():
    # No system call, file or network instruction exists, and every byte that is
    # not a listed opcode is an illegal instruction rather than a host action.
    names = set(software.OPCODES)
    assert not names & {"SYSCALL", "INT", "OPEN", "EXEC", "SOCKET", "CONNECT", "SEND", "RECV"}
    opcodes = {opcode for opcode, _ in software.OPCODES.values()}
    assert len(opcodes) == len(names) and 0x0A not in opcodes and 0x00 not in opcodes
    for byte in sorted(set(range(256)) - opcodes):
        program = software.Program(bytes([byte, 0, 0, 0]), b"", 0x1000, 0x3000, (("main", 0x1000),))
        assert software.run(program).reason.startswith("illegal instruction")


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=24), st.integers(0, 2**16))
def test_any_bytes_run_to_a_bounded_outcome(code, seed):
    program = software.Program(code, b"", 0x1000, 0x3000, (("main", 0x1000),))
    result = software.run(program, b"input\n", seed=seed, max_steps=200)
    assert result.outcome in {"exit", "shell", "abort", "fault", "timeout"}
    assert result.steps <= 200


def test_run_validates_its_inputs():
    program = software.assemble("main: HALT")
    with pytest.raises(TypeError, match="program must be a Program"):
        software.run("main: HALT")
    with pytest.raises(TypeError, match="mitigations must be Mitigations"):
        software.run(program, mitigations={"canary": True})
    with pytest.raises(TypeError, match="stdin must be bytes"):
        software.run(program, "text")
    with pytest.raises(TypeError, match="seed must be an integer"):
        software.run(program, seed=1.5)
    with pytest.raises(ValueError, match="max_steps must be an integer >= 1"):
        software.run(program, max_steps=0)
    with pytest.raises(ValueError, match="at most 256 bytes"):
        software.run(program, environment=bytes(257))
    with pytest.raises(ValueError, match="no label 'main'"):
        software.run(software.assemble("start: HALT"))
    with pytest.raises(TypeError, match="source must be a str"):
        software.assemble(b"main: HALT")
    with pytest.raises(TypeError, match="program must be a Program"):
        software.disassemble(b"\x01")
    with pytest.raises(ValueError, match="base must leave room"):
        software.toy_libc(0xFFF0)


def test_mitigations_are_validated():
    with pytest.raises(TypeError, match="canary must be a bool"):
        software.Mitigations(canary=1)
    with pytest.raises(TypeError, match="aslr_bits must be an integer"):
        software.Mitigations(aslr_bits=True)
    with pytest.raises(ValueError, match="aslr_bits must be at most 8"):
        software.Mitigations(aslr_bits=9)
    with pytest.raises(ValueError, match="aslr_bits must be an integer >= 0"):
        software.Mitigations(aslr_bits=-1)
