"""Buffer overflows: Anderson's monitor, the fingerd worm and stack smashing."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

software = csk.software


def test_anderson_overflow_reaches_the_privileged_flag():
    result = software.anderson_overflow()
    assert result.outcome == "shell"
    assert result.shell_command == b"supervisor"


def test_anderson_bounds_check_refuses_the_long_request():
    result = software.anderson_overflow(bounds_checked=True)
    assert result.outcome == "exit"
    assert result.output == b"refused\n"
    assert result.shell_command is None


def test_monitor_accepts_an_honest_request_either_way():
    for checked in (False, True):
        program = software.monitor_target(bounds_checked=checked)
        result = software.run(program, bytes([8]) + b"ABCDEFGH")
        assert (result.outcome, result.output) == ("exit", b"done\n")


def test_fingerd_echoes_a_normal_request():
    result = software.run(software.fingerd_target(), b"guest\n")
    assert (result.outcome, result.output) == ("exit", b"no such user: guest\n")


def test_fingerd_attack_runs_injected_code_from_the_stack():
    result = software.fingerd_attack()
    assert result.outcome == "shell"
    assert result.shell_command == b"/bin/sh"


def test_a_long_request_without_a_valid_return_address_crashes():
    result = software.run(software.fingerd_target(), b"A" * 40 + b"\n")
    assert result.crashed


@pytest.mark.parametrize(
    ("mitigations", "outcome", "mitigation"),
    [
        (software.Mitigations(canary=True), "fault", "canary"),
        (software.Mitigations(wx=True), "fault", "wx"),
        (software.Mitigations(cfi=True), "fault", "cfi"),
    ],
)
def test_each_mitigation_stops_code_injection(mitigations, outcome, mitigation):
    result = software.fingerd_attack(mitigations)
    assert (result.outcome, result.mitigation) == (outcome, mitigation)


def test_aslr_moves_the_stack_away_from_the_hard_coded_address():
    aslr = software.Mitigations(aslr_bits=8)
    outcomes = [software.fingerd_attack(aslr, seed=s).outcome for s in range(20)]
    assert outcomes.count("shell") < 5


def test_shellcode_is_position_independent():
    code = software.shellcode(buffer_size=64, offset=10)
    assert code.endswith(b"/bin/sh\x00")
    assert b"\n" not in code


def test_stack_smash_without_jitter_always_lands():
    result = software.stack_smash(sled_length=0, jitter=0, trials=5)
    assert result.successes == result.trials == 5
    assert result.success_rate == 1.0


def test_stack_smash_success_matches_the_sled_formula():
    result = software.stack_smash(sled_length=16, jitter=63, trials=200, seed=7)
    assert abs(result.expected_rate - 17 / 64) < 1e-10
    assert abs(result.success_rate - result.expected_rate) < 0.1
    assert len(result.environment_sizes) == 200


@settings(max_examples=25, deadline=None)
@given(st.integers(0, 40), st.integers(0, 40), st.integers(0, 2**16))
def test_a_landing_is_exactly_a_shift_within_the_sled(sled, jitter, seed):
    result = software.stack_smash(sled_length=sled, jitter=jitter, trials=4, seed=seed)
    assert result.successes == sum(d <= sled for d in result.environment_sizes)


def test_a_longer_sled_never_hurts():
    rates = [software.stack_smash(L, 40, trials=60, seed=3).success_rate for L in (0, 10, 20, 40)]
    assert rates == sorted(rates) and rates[-1] == 1.0


def test_overflow_inputs_are_validated():
    with pytest.raises(TypeError, match="bounds_checked must be a bool"):
        software.anderson_overflow(bounds_checked=1)
    with pytest.raises(ValueError, match="sled_length must be at most 45"):
        software.stack_smash(sled_length=46)
    with pytest.raises(ValueError, match="jitter must be at most 200"):
        software.stack_smash(jitter=201)
    with pytest.raises(ValueError, match="trials must be an integer >= 1"):
        software.stack_smash(trials=0)
    with pytest.raises(ValueError, match="offset must be an integer >= 0"):
        software.shellcode(64, -1)
    with pytest.raises(ValueError, match="does not fit"):
        software.shellcode(16, 0)
    with pytest.raises(TypeError, match="mitigations must be Mitigations"):
        software.fingerd_attack("none")
