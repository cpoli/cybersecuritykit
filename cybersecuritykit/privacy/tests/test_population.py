"""The synthetic population every re-identification example draws from."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

privacy = csk.privacy


def test_population_is_seeded_and_consistent():
    people = privacy.synthetic_population(200, seed=5)
    assert people == privacy.synthetic_population(200, seed=5)
    assert people != privacy.synthetic_population(200, seed=6)
    assert len({p.name for p in people}) == 200
    for p in people:
        year, month, day = (int(x) for x in p.birth_date.split("-"))
        assert p.age == privacy.REFERENCE_YEAR - 1 - year
        assert 1 <= month <= 12 and 2 <= day <= 28
        assert p.sex in ("F", "M")
        assert p.zip_code in privacy.ZIP_CODES
        assert p.condition in privacy.CONDITIONS


def test_custom_zip_codes_and_conditions_are_used():
    people = privacy.synthetic_population(
        50, seed=1, zip_codes=("00001",), conditions=("x", "y")
    )
    assert {p.zip_code for p in people} == {"00001"}
    assert {p.condition for p in people} <= {"x", "y"}


@settings(max_examples=20, deadline=None)
@given(st.integers(1, 300), st.integers(0, 1000))
def test_population_size(size, seed):
    assert len(privacy.synthetic_population(size, seed=seed)) == size


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.synthetic_population(0), ValueError),
        (lambda: privacy.synthetic_population(5, seed="1"), TypeError),
        (lambda: privacy.synthetic_population(5, zip_codes=()), ValueError),
        (lambda: privacy.synthetic_population(5, zip_codes=("1234",)), ValueError),
        (lambda: privacy.synthetic_population(5, conditions=()), ValueError),
    ],
)
def test_population_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
