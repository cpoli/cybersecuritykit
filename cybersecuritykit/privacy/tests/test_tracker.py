"""Denning, Denning and Schwartz's tracker (1979)."""

import pytest

import cybersecuritykit as csk

privacy = csk.privacy

PEOPLE = privacy.synthetic_population(60, seed=11)
TARGET = PEOPLE[17]


def is_target(p):
    return p.name == TARGET.name


def is_female(p):
    return p.sex == "F"


def age(p):
    return p.age


def test_query_set_size_control_refuses_small_and_large_sets():
    assert privacy.restricted_query(PEOPLE, is_target, k=3) is None
    assert privacy.restricted_query(PEOPLE, lambda p: not is_target(p), k=3) is None
    assert privacy.restricted_query(PEOPLE, lambda p: True, k=1) is None
    females = sum(p.sex == "F" for p in PEOPLE)
    assert privacy.restricted_query(PEOPLE, is_female, k=3) == females
    total_age = sum(p.age for p in PEOPLE if p.sex == "F")
    assert privacy.restricted_query(PEOPLE, is_female, k=3, value=age) == total_age


def test_general_tracker_recovers_a_refused_individual_query():
    # q(C) = q(C or T) + q(C or not T) - q(T) - q(not T), Denning et al. (1979).
    attack = privacy.tracker_attack(PEOPLE, is_target, is_female, k=3, value=age)
    assert attack.direct is None
    assert attack.answer == TARGET.age
    assert attack.truth == TARGET.age
    assert len(attack.queries) == 4
    count = privacy.tracker_attack(PEOPLE, is_target, is_female, k=3)
    assert count.answer == 1


def test_tracker_too_small_for_k_is_refused():
    def tiny(p):
        return p.name in {PEOPLE[0].name, PEOPLE[1].name}

    with pytest.raises(ValueError, match="general tracker"):
        privacy.tracker_attack(PEOPLE, is_target, tiny, k=3)


def test_permitted_target_needs_no_tracker():
    attack = privacy.tracker_attack(PEOPLE, is_female, is_target, k=1)
    assert attack.direct == attack.truth
    assert attack.answer == attack.truth


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.restricted_query(PEOPLE, is_female, k=0), ValueError),
        (lambda: privacy.restricted_query(PEOPLE, is_female, k=True), TypeError),
        (lambda: privacy.restricted_query([], is_female, k=1), ValueError),
    ],
)
def test_tracker_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
