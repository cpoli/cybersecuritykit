"""Goguen-Meseguer noninterference checked by exhaustive search, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access


def test_writing_down_interferes_in_one_step():
    result = access.noninterference(
        access.shared_file_machine("none"), access.SHARED_FILE_COMMANDS, 2, "low"
    )
    assert not result.holds
    assert result.counterexample == (("high", "write"),)
    assert result.observed != result.purged


def test_bell_lapadula_alone_still_leaks_through_the_shared_lock():
    result = access.noninterference(
        access.shared_file_machine("blp"), access.SHARED_FILE_COMMANDS, 3, "low"
    )
    assert not result.holds
    # A storage channel: low learns that high holds the lock.
    assert result.counterexample == (("high", "lock"), ("low", "lock"))
    assert result.observed == ("", False) and result.purged == ("", True)


def test_partitioning_every_resource_by_level_gives_noninterference():
    result = access.noninterference(
        access.shared_file_machine("partitioned"), access.SHARED_FILE_COMMANDS, 3, "low"
    )
    assert result.holds and result.counterexample is None
    assert result.sequences == 6 + 6**2 + 6**3


def test_high_may_see_low_so_a_high_observer_never_has_anything_purged():
    result = access.noninterference(
        access.shared_file_machine("none"), access.SHARED_FILE_COMMANDS, 2, "high"
    )
    assert result.holds


def test_any_deterministic_machine_can_be_checked():
    counter = access.state_machine(
        initial=0,
        step=lambda state, user, cmd: state + 1,
        observe=lambda state, user: state,
        levels={"spy": 0, "agent": 1},
    )
    result = access.noninterference(counter, {"spy": ["tick"], "agent": ["tick"]}, 2, "spy")
    assert result.counterexample == (("agent", "tick"),) and (result.observed, result.purged) == (
        1,
        0,
    )


def test_noninterference_inputs_are_validated():
    machine = access.shared_file_machine("blp")
    with pytest.raises(ValueError, match="policy"):
        access.shared_file_machine("chinese wall")
    with pytest.raises(ValueError, match="observer"):
        access.noninterference(machine, access.SHARED_FILE_COMMANDS, 1, "eve")
    with pytest.raises(ValueError, match="level"):
        access.noninterference(machine, {"eve": ["write"]}, 1, "low")
    with pytest.raises(ValueError):
        access.noninterference(machine, access.SHARED_FILE_COMMANDS, 0, "low")
    with pytest.raises(TypeError, match="callable"):
        access.state_machine(0, None, lambda s, u: s, {"a": 0})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="integer"):
        access.state_machine(0, lambda s, u, c: s, lambda s, u: s, {"a": "high"})  # type: ignore[dict-item]
