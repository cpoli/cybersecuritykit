"""Sweeney's linkage attack on ZIP code, sex and date of birth (2000)."""

import pytest

import cybersecuritykit as csk

privacy = csk.privacy


def person(name, zip_code, sex, birth, condition="flu"):
    return privacy.Person(name, zip_code, sex, birth, 1999 - int(birth[:4]), condition)


TOY = (
    person("A", "13053", "F", "1950-03-04", "asthma"),
    person("B", "13053", "F", "1950-03-04", "flu"),
    person("C", "13053", "M", "1950-03-04", "diabetes"),
    person("D", "13058", "F", "1961-07-09", "migraine"),
    person("E", "13058", "M", "1961-08-09", "flu"),
)


def test_uniqueness_counts_singleton_classes():
    full = privacy.uniqueness(TOY)
    assert full.quasi == ("zip_code", "sex", "birth_date")
    assert (full.total, full.unique) == (5, 3)
    assert full.fraction == 0.6
    assert full.class_sizes == (1, 1, 1, 2)
    zip_only = privacy.uniqueness(TOY, ("zip_code",))
    assert (zip_only.unique, zip_only.class_sizes) == (0, (2, 3))


def test_linkage_names_the_unique_records():
    voters = tuple(privacy.Person(p.name, p.zip_code, p.sex, p.birth_date, p.age, "") for p in TOY)
    result = privacy.linkage_attack(TOY, voters)
    assert (result.released, result.linked, result.correct) == (5, 3, 3)
    assert set(result.links) == {("C", "diabetes"), ("D", "migraine"), ("E", "flu")}


def test_partial_voter_roll_can_mislink():
    # B is not on the roll, so A's voter record is the only match for B's diagnosis.
    voters = (TOY[0], TOY[2])
    result = privacy.linkage_attack(TOY, voters)
    assert result.linked == 3
    assert result.correct == 2
    assert ("A", "flu") in result.links


def test_synthetic_population_is_mostly_unique_on_zip_sex_birth_date():
    people = privacy.synthetic_population(1000, seed=3)
    assert privacy.uniqueness(people).fraction > 0.9
    assert privacy.uniqueness(people, ("zip_code", "sex", "age")).fraction < 0.5


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.uniqueness(()), ValueError),
        (lambda: privacy.uniqueness(TOY, ()), ValueError),
        (lambda: privacy.uniqueness(TOY, ("name",)), ValueError),
        (lambda: privacy.linkage_attack(TOY, (), ("zip_code",)), ValueError),
    ],
)
def test_linkage_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
