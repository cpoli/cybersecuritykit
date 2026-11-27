"""Tests for cybersecuritykit.detection.systems.audit."""

import pytest

import cybersecuritykit as csk

detection = csk.detection


def test_audit_log_is_seeded_ordered_and_labelled():
    log = detection.audit_log(4, 10, masquerades=2, attack_from=5, seed=1)
    assert log == detection.audit_log(4, 10, masquerades=2, attack_from=5, seed=1)
    assert log != detection.audit_log(4, 10, masquerades=2, attack_from=5, seed=2)
    assert len(log) == 40
    assert [(r.day, r.user) for r in log[:5]] == [
        (0, "user00"),
        (0, "user01"),
        (0, "user02"),
        (0, "user03"),
        (1, "user00"),
    ]
    attacks = [r for r in log if r.is_attack]
    assert len(attacks) == 2
    assert all(r.day >= 5 and r.label == "masquerader" for r in attacks)
    assert all(0.0 <= r.hour < 24 and r.cpu >= 0 and r.files >= 0 for r in log)


def test_audit_log_rejects_bad_arguments():
    with pytest.raises(ValueError, match="at most 100"):
        detection.audit_log(101)
    with pytest.raises(ValueError, match="exceeds"):
        detection.audit_log(2, 3, masquerades=3, attack_from=2)
    with pytest.raises(ValueError):
        detection.audit_log(0)
    with pytest.raises(TypeError):
        detection.audit_log(2, True)
    with pytest.raises(TypeError):
        detection.audit_log(seed=1.5)


def test_denning_model_catches_masqueraders_without_false_alarms():
    log = detection.audit_log(4, 20, masquerades=3, attack_from=10, seed=1)
    result = detection.denning_model(log[:40], log[40:])
    assert result.confusion.tp == 3 and result.confusion.fn == 0
    assert result.d == 4.0
    assert len(result.profiles) == 4 * len(detection.AUDIT_METRICS)
    profile = result.profiles[0]
    low, high = profile.bounds(2.0)
    assert abs((high - low) - 4 * profile.std) < 1e-10
    assert profile.sessions == 10


def test_denning_model_flags_unknown_users_and_narrow_intervals():
    log = detection.audit_log(2, 6, seed=3)
    train = [r for r in log if r.user == "user00" and r.day < 4]
    test = [r for r in log if r.day >= 4]
    result = detection.denning_model(train, test, metrics=["hour"], d=1e-9)
    assert {r.user for r in result.flagged} == {"user00", "user01"}
    assert result.confusion.fp == len(test)


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"metrics": []}, ValueError),
        ({"metrics": ["shell"]}, ValueError),
        ({"d": 0.0}, ValueError),
    ],
)
def test_denning_model_rejects_bad_options(kwargs, error):
    log = detection.audit_log(2, 4, seed=1)
    with pytest.raises(error):
        detection.denning_model(log, log, **kwargs)


def test_denning_model_rejects_bad_training_data():
    log = detection.audit_log(2, 4, seed=1)
    with pytest.raises(ValueError, match="empty"):
        detection.denning_model([], log)
    with pytest.raises(ValueError, match="two training"):
        detection.denning_model(log[:2], log)
    with pytest.raises(TypeError):
        detection.denning_model(["record"], log)
    with pytest.raises(TypeError):
        detection.denning_model(log, [None])
