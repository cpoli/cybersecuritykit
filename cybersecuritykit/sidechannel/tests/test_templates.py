"""Tests for template attacks."""

import pytest

import cybersecuritykit as csk

sc = csk.sidechannel


@pytest.fixture(scope="module")
def templates():
    profiling = sc.aes_power_traces(bytes(16), 3000, seed=1)
    return sc.build_templates(profiling, bytes(16), 5)


def test_templates_choose_the_leaking_samples(templates):
    assert templates.byte == 5 and set(templates.points) == {5, 21}
    assert len(templates.means) == 256 and len(templates.precision) == 2
    assert templates.profiling_traces == 3000


def test_a_handful_of_victim_traces_suffice(templates):
    victim = sc.aes_power_traces(bytes(range(16)), 10, seed=2)
    guess = sc.template_attack(templates, victim)
    assert guess.key_byte == 5 and guess.traces == 10


def test_template_inputs_are_validated(templates):
    few = sc.aes_power_traces(bytes(16), 100, seed=0)
    with pytest.raises(ValueError, match="256 values"):
        sc.build_templates(few, bytes(16), 0)
    with pytest.raises(ValueError, match="trace length"):
        sc.build_templates(few, bytes(16), 0, points=99)
    with pytest.raises(ValueError):
        sc.build_templates(few, bytes(16), 0, points=0)
    with pytest.raises(ValueError):
        sc.build_templates(few, b"k", 0)
