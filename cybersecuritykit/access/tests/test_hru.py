"""Harrison-Ruzzo-Ullman commands and bounded safety search, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

# The classic owner-confers command and a file-creation command.
CONFER_READ = access.hru_command(
    "confer_read",
    ("owner", "friend", "file"),
    [("own", "owner", "file")],
    [("enter", "read", "friend", "file")],
)
CREATE_FILE = access.hru_command(
    "create_file",
    ("process", "file"),
    [],
    [("create_object", "file"), ("enter", "own", "process", "file")],
)

# Tadeusz Rado's two-state busy beaver: halts after six steps with four 1s.
BUSY_BEAVER = {
    ("A", "0"): ("B", "1", "R"),
    ("A", "1"): ("B", "1", "L"),
    ("B", "0"): ("A", "1", "L"),
    ("B", "1"): ("H", "1", "R"),
}


def test_a_command_runs_only_when_its_conditions_hold():
    m = access.access_matrix({("alice", "f"): {"own"}}, subjects=["bob"])
    after = access.hru_apply(m, CONFER_READ, ("alice", "bob", "f"))
    assert after.rights("bob", "f") == frozenset({"read"})
    # In HRU every subject is also an object (a column).
    assert set(after.subjects) <= set(after.objects)
    with pytest.raises(PermissionError, match="own"):
        access.hru_apply(m, CONFER_READ, ("bob", "alice", "f"))


def test_create_and_destroy_operations_change_rows_and_columns():
    spawn = access.hru_command(
        "spawn",
        ("parent", "child"),
        [],
        [("create_subject", "child"), ("enter", "own", "parent", "child")],
    )
    kill = access.hru_command(
        "kill", ("parent", "child"), [("own", "parent", "child")], [("destroy_subject", "child")]
    )
    m = access.access_matrix({}, subjects=["init"])
    m = access.hru_apply(m, spawn, ("init", "sh"))
    assert m.subjects == ("init", "sh") and m.rights("init", "sh") == {"own"}
    m = access.hru_apply(m, CREATE_FILE, ("sh", "tmp"))
    m = access.hru_apply(m, kill, ("init", "sh"))
    assert m.subjects == ("init",) and m.objects == ("init", "tmp") and not m.cells
    unlink = access.hru_command(
        "unlink", ("p", "f"), [], [("delete", "own", "p", "f"), ("destroy_object", "f")]
    )
    assert access.hru_apply(m, unlink, ("init", "tmp")).objects == ("init",)


@pytest.mark.parametrize(
    ("arguments", "match"),
    [
        (("init", "init"), "already exists"),
        (("ghost", "f"), "not a subject"),
        (("init",), "2 arguments"),
    ],
)
def test_ill_formed_runs_are_rejected(arguments, match):
    m = access.access_matrix({}, subjects=["init"])
    with pytest.raises(ValueError, match=match):
        access.hru_apply(m, CREATE_FILE, arguments)


def test_destroying_a_subject_as_an_object_is_rejected():
    rm = access.hru_command("rm", ("f",), [], [("destroy_object", "f")])
    m = access.access_matrix({}, subjects=["init"])
    with pytest.raises(ValueError, match="subject"):
        access.hru_apply(m, rm, ("init",))
    with pytest.raises(ValueError, match="not an object"):
        access.hru_apply(m, rm, ("ghost",))


@pytest.mark.parametrize(
    ("parameters", "conditions", "operations", "match"),
    [
        (("a", "a"), [], [], "distinct"),
        (("a",), [("own", "a", "b")], [], "parameter"),
        (("a",), [], [("enter", "own", "a", "b")], "parameter"),
        (("a",), [], [("teleport", "a")], "operation"),
        (("a",), [], [("enter", "own", "a")], "operation"),
        (("a",), [("own", "a")], [], "condition"),
    ],
)
def test_malformed_commands_are_rejected(parameters, conditions, operations, match):
    with pytest.raises(ValueError, match=match):
        access.hru_command("bad", parameters, conditions, operations)


def test_safety_search_finds_the_shortest_leak():
    system = access.hru_system(
        access.access_matrix({}, subjects=["alice", "bob"]), [CREATE_FILE, CONFER_READ]
    )
    result = access.hru_safety(system, "read", max_depth=3, max_creates=1)
    assert result.leaked
    assert [step.command for step in result.witness] == ["create_file", "confer_read"]
    assert result.final is not None and "read" in result.final.rights("bob", "new1") | (
        result.final.rights("alice", "new1")
    )


def test_a_system_without_a_way_to_enter_the_right_is_proved_safe():
    system = access.hru_system(access.access_matrix({}, subjects=["alice", "bob"]), [CREATE_FILE])
    result = access.hru_safety(system, "read", max_depth=4, max_creates=2)
    assert not result.leaked and result.exhausted
    assert result.witness == () and result.final is None
    assert result.states == 1 + 2 + 4  # each process creates up to two files


def test_commands_that_commute_reach_each_state_once():
    m = access.access_matrix({("alice", "f"): {"own"}}, subjects=["bob"])
    result = access.hru_safety(access.hru_system(m, [CONFER_READ]), "write", 4, 0)
    assert not result.leaked and result.exhausted
    assert result.states == 4  # nobody, alice, bob, or both may read f


def test_a_system_takes_only_commands():
    with pytest.raises(TypeError, match="HRUCommand"):
        access.hru_system(access.access_matrix({}, subjects=["alice"]), ["confer_read"])


def test_hitting_the_depth_bound_leaves_safety_unknown():
    system = access.hru_system(access.access_matrix({}, subjects=["alice"]), [CREATE_FILE])
    result = access.hru_safety(system, "read", max_depth=1, max_creates=5)
    assert not result.leaked and not result.exhausted and result.depth == 1


def test_hitting_the_state_bound_leaves_safety_unknown():
    system = access.hru_system(access.access_matrix({}, subjects=["alice"]), [CREATE_FILE])
    result = access.hru_safety(system, "read", max_depth=5, max_creates=5, max_states=3)
    assert not result.leaked and not result.exhausted and result.states == 3


def test_the_busy_beaver_halts_so_its_hru_encoding_leaks_the_halting_state():
    system = access.turing_machine_hru(BUSY_BEAVER, "A", "H", ["0", "0", "0"], head=2)
    assert system.matrix.subjects == ("c0", "c1", "c2")
    result = access.hru_safety(system, "H", max_depth=8, max_creates=2)
    assert result.leaked and len(result.witness) == 6
    tape = [s for s in result.final.subjects if "1" in result.final.rights(s, s)]
    assert len(tape) == 4  # the busy beaver writes four 1s
    assert result.witness[0].command == "A0R_end"  # the first move extends the tape


def test_a_machine_that_runs_forever_never_leaks_within_any_bound():
    runaway = {("A", "0"): ("A", "0", "R")}
    system = access.turing_machine_hru(runaway, "A", "H", ["0"])
    result = access.hru_safety(system, "H", max_depth=5, max_creates=10)
    assert not result.leaked and not result.exhausted


@pytest.mark.parametrize(
    ("transitions", "match"),
    [
        ({("A", "0"): ("H", "0", "S")}, "move"),
        ({("A", "A"): ("H", "A", "R")}, "disjoint"),
        ({("A", "own"): ("H", "own", "R")}, "reserved"),
    ],
)
def test_malformed_turing_machines_are_rejected(transitions, match):
    with pytest.raises(ValueError, match=match):
        access.turing_machine_hru(transitions, "A", "H", ["0"])


def test_turing_machine_inputs_are_validated():
    with pytest.raises(ValueError, match="head"):
        access.turing_machine_hru(BUSY_BEAVER, "A", "H", ["0"], head=1)
    with pytest.raises(ValueError, match="tape"):
        access.turing_machine_hru(BUSY_BEAVER, "A", "H", [])
