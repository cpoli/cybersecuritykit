"""Random fuzzing (Miller 1990) and coverage-guided fuzzing (AFL, 2013)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software


def test_the_magic_target_aborts_only_on_its_magic():
    target = software.magic_target(b"CSK!")
    assert software.run(target, b"CSK!").outcome == "abort"
    assert software.run(target, b"CSK?").outcome == "exit"
    edges = [len(software.run(target, p).coverage) for p in (b"xxxx", b"Cxxx", b"CSxx", b"CSKx")]
    assert edges == sorted(set(edges))  # every matching byte reaches a new edge


def test_random_inputs_crash_the_gets_daemon_often():
    result = software.random_fuzz(software.fingerd_target(), trials=60, seed=1)
    assert result.executions == 60 and 0 < result.crashes < 60
    assert software.run(software.fingerd_target(), result.first_crash).crashed
    assert result.corpus == ()


def test_random_inputs_never_find_a_four_byte_magic():
    result = software.random_fuzz(software.magic_target(), trials=300, seed=2)
    assert result.crashes == 0 and result.first_crash is None and result.first_crash_at is None


def test_coverage_guidance_finds_the_magic():
    result = software.coverage_fuzz(software.magic_target(), trials=20000, seed=3)
    assert result.first_crash == b"CSK!" and result.first_crash_at is not None
    assert result.executions == result.first_crash_at  # it stops at the first crash
    assert len(result.corpus) >= 4
    assert result.coverage_history[-1] > result.coverage_history[0]


def test_coverage_fuzzing_can_run_out_of_trials():
    result = software.coverage_fuzz(software.magic_target(b"\x00\x01\x02\x03\x04\x05"), trials=50)
    assert result.executions == 50 and result.first_crash is None


@settings(max_examples=25, deadline=None)
@given(st.integers(0, 2**16), st.booleans())
def test_coverage_history_is_monotone_and_seeded(seed, guided):
    fuzz = software.coverage_fuzz if guided else software.random_fuzz
    a = fuzz(software.magic_target(), trials=20, seed=seed)
    b = fuzz(software.magic_target(), trials=20, seed=seed)
    assert a == b
    history = a.coverage_history
    assert len(history) == a.executions
    assert all(x <= y for x, y in zip(history, history[1:], strict=False))


def test_fuzz_inputs_are_validated():
    with pytest.raises(ValueError, match="magic must not be empty"):
        software.magic_target(b"")
    with pytest.raises(ValueError, match="magic must be at most 8 bytes"):
        software.magic_target(b"x" * 9)
    with pytest.raises(ValueError, match="trials must be an integer >= 1"):
        software.random_fuzz(software.magic_target(), trials=0)
    with pytest.raises(ValueError, match="max_length must be an integer >= 1"):
        software.random_fuzz(software.magic_target(), max_length=0)
    with pytest.raises(ValueError, match="seeds must be a non-empty tuple of bytes"):
        software.coverage_fuzz(software.magic_target(), seeds=())
    with pytest.raises(TypeError, match="program must be a Program"):
        software.coverage_fuzz(b"")


def test_mutations_respect_the_length_bounds():
    result = software.coverage_fuzz(software.magic_target(), 200, seeds=(b"A",), max_length=1)
    assert all(len(x) == 1 for x in result.corpus)
