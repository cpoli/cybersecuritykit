"""Symbolic execution (King 1976) and concolic testing (DART, 2005)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software


def test_dart_target_matches_the_papers_example():
    # h(x, y): if x != y and 2*x == x + 10, abort.
    target = software.dart_target()
    assert software.run(target, bytes([10, 3])).outcome == "abort"
    assert software.run(target, bytes([10, 10])).outcome == "exit"
    assert software.run(target, bytes([4, 3])).outcome == "exit"


def test_symbolic_execution_enumerates_every_feasible_path():
    paths = software.symbolic_execute(software.dart_target(), 2)
    assert sorted(p.outcome for p in paths) == ["abort", "exit", "exit"]
    crash = next(p for p in paths if p.outcome == "abort")
    assert crash.constraints == ("in[0] - in[1] != 0", "in[0] - 10 == 0")
    assert software.run(software.dart_target(), crash.example).outcome == "abort"


def test_magic_paths_are_one_per_matched_prefix():
    paths = software.symbolic_execute(software.magic_target(b"CSK!"), 4)
    assert len(paths) == 5
    assert [p.example for p in paths if p.outcome == "abort"] == [b"CSK!"]


@settings(max_examples=25, deadline=None)
@given(st.binary(min_size=1, max_size=3))
def test_every_example_follows_its_own_path(magic):
    target = software.magic_target(magic)
    for path in software.symbolic_execute(target, len(magic)):
        assert software.run(target, path.example).outcome == path.outcome


def test_multi_byte_constraints_are_solved():
    program = software.assemble(
        """
main:
    MOVI r0, buf
    MOVI r1, 2
    READ r0, r1
    MOVI r0, buf
    LDB r1, r0
    MOVI r2, 1
    ADD r0, r2
    LDB r2, r0
    ADD r1, r2
    MOVI r3, 0x100
    SUB r1, r3
    JZ r1, boom
    NOP
    JMP done
boom:
    ABORT
done:
    HALT
.data
buf: .zero 2
"""
    )
    crash = [p for p in software.symbolic_execute(program, 2) if p.outcome == "abort"]
    assert crash[0].constraints == ("in[0] + in[1] - 256 == 0",)
    assert sum(crash[0].example) == 256


def test_a_loop_runs_out_of_steps():
    program = software.assemble("main:\n JMP main")
    (path,) = software.symbolic_execute(program, 1, max_steps=10)
    assert path.outcome == "timeout" and path.constraints == ()


def test_max_paths_bounds_the_search():
    assert len(software.symbolic_execute(software.magic_target(b"CSK!"), 4, max_paths=2)) == 2


def test_infeasible_branches_are_pruned():
    program = software.assemble(
        """
main:
    MOVI r0, buf
    MOVI r1, 1
    READ r0, r1
    LDB r1, r0
    MOVI r2, 7
    SUB r1, r2
    JNZ r1, done
    JNZ r1, done
    ABORT
done:
    HALT
.data
buf: .zero 1
"""
    )
    paths = software.symbolic_execute(program, 1)
    assert sorted(p.outcome for p in paths) == ["abort", "exit"]


def test_concolic_testing_flips_branches_until_the_crash():
    result = software.concolic_test(software.dart_target(), 2, seed=1)
    assert software.run(software.dart_target(), result.crash).outcome == "abort"
    assert len(result.inputs) <= 3 and len(result.paths) == len(result.inputs)


def test_concolic_testing_finds_the_magic_in_five_runs():
    result = software.concolic_test(software.magic_target(b"CSK!"), 4)
    assert result.crash == b"CSK!" and len(result.inputs) <= 5


def test_concolic_testing_gives_up_without_a_crash():
    program = software.assemble("main:\n MOVI r0, 0\n HALT")
    result = software.concolic_test(program, 1, max_iterations=3)
    assert result.crash is None and len(result.inputs) == 1
    capped = software.concolic_test(software.magic_target(b"CSK!"), 4, max_iterations=2)
    assert capped.crash is None and len(capped.inputs) == 2


def test_unsupported_instructions_are_rejected():
    with pytest.raises(ValueError, match="does not model CANARY"):
        software.symbolic_execute(software.format_string_target(), 4)
    loader = software.assemble(
        "main:\n MOVI r0, buf\n MOVI r1, 1\n READ r0, r1\n LDB r1, r0\n LDB r2, r1\n HALT\n"
        ".data\nbuf: .zero 1"
    )
    with pytest.raises(ValueError, match="symbolic address"):
        software.symbolic_execute(loader, 1)


def test_symbolic_inputs_are_validated():
    with pytest.raises(ValueError, match="input_length must be at most 8"):
        software.symbolic_execute(software.dart_target(), 9)
    with pytest.raises(TypeError, match="program must be a Program"):
        software.concolic_test("main", 1)
    with pytest.raises(ValueError, match="max_paths must be an integer >= 1"):
        software.symbolic_execute(software.dart_target(), 2, max_paths=0)


_CONTRADICTION = """
main:
    MOVI r0, buf
    MOVI r1, 1
    READ r0, r1
    LDB r1, r0
    MOVI r2, 7
    SUB r1, r2
    MOVI r3, 1
    JZ r3, done
    MOVI r3, 0
    JZ r3, check
    ABORT
check:
    JNZ r1, done
    JZ r1, again
    ABORT
again:
    JNZ r1, done
    HALT
done:
    HALT
.data
buf: .zero 1
"""


def test_concrete_and_contradictory_branches_add_no_paths():
    program = software.assemble(_CONTRADICTION)
    paths = software.symbolic_execute(program, 1)
    assert [p.constraints for p in paths] == [
        ("in[0] - 7 == 0", "in[0] - 7 == 0", "in[0] - 7 == 0"),
        ("in[0] - 7 != 0",),
    ]
    assert all(p.outcome == "exit" for p in paths)


def test_concolic_testing_skips_unsolvable_negations():
    program = software.assemble(_CONTRADICTION)
    result = software.concolic_test(program, 1, seed=3)
    assert result.crash is None
    assert {p[0] for p in result.paths} == {"in[0] - 7 == 0", "in[0] - 7 != 0"}


def test_concolic_runs_out_of_steps():
    result = software.concolic_test(software.assemble("main:\n JMP main"), 1, max_steps=5)
    assert result.crash is None and result.paths == ((),)


def test_running_off_the_code_is_an_error():
    with pytest.raises(ValueError, match="no instruction at"):
        software.symbolic_execute(software.assemble("main:\n NOP"), 1)
