"""Bell-LaPadula and Biba on the lattice of levels, via cybersecuritykit.access."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

import cybersecuritykit as csk

access = csk.access

UNCLASSIFIED = access.security_level(0)
SECRET_NUCLEAR = access.security_level(2, {"NUCLEAR"})
SECRET = access.security_level(2)
TOP_SECRET_ALL = access.security_level(3, {"NUCLEAR", "NATO"})

levels = st.builds(
    access.security_level,
    st.integers(0, 3),
    st.frozensets(st.sampled_from(["A", "B", "C"])),
)


def test_dominance_needs_both_rank_and_categories():
    assert access.dominates(TOP_SECRET_ALL, SECRET_NUCLEAR)
    assert access.dominates(SECRET_NUCLEAR, SECRET)
    # Higher rank alone is not enough: a TOP SECRET reader without NATO cannot read NATO data.
    assert not access.dominates(access.security_level(3), access.security_level(0, {"NATO"}))


@given(levels, levels, levels)
def test_join_and_meet_are_least_upper_and_greatest_lower_bounds(a, b, c):
    j, m = access.level_join(a, b), access.level_meet(a, b)
    assert access.dominates(j, a) and access.dominates(j, b)
    assert access.dominates(a, m) and access.dominates(b, m)
    if access.dominates(c, a) and access.dominates(c, b):
        assert access.dominates(c, j)
    if access.dominates(a, c) and access.dominates(b, c):
        assert access.dominates(m, c)


def test_the_lattice_of_two_ranks_and_two_categories_has_eight_points():
    points = access.security_lattice(2, ["NATO", "NUCLEAR"])
    assert len(points) == 8
    assert points[0] == access.security_level(0)
    assert points[-1] == access.security_level(1, {"NATO", "NUCLEAR"})


@pytest.mark.parametrize(
    ("subject", "obj", "mode", "allowed"),
    [
        (SECRET_NUCLEAR, UNCLASSIFIED, "read", True),  # simple security: read down
        (SECRET, SECRET_NUCLEAR, "read", False),  # no read up (missing category)
        (SECRET_NUCLEAR, UNCLASSIFIED, "append", False),  # *-property: no write down
        (SECRET, TOP_SECRET_ALL, "append", True),  # blind write up
        (SECRET, SECRET, "write", True),  # read-write needs equal levels
        (SECRET, SECRET_NUCLEAR, "write", False),
        (TOP_SECRET_ALL, UNCLASSIFIED, "execute", True),  # neither observes nor alters
    ],
)
def test_bell_lapadula_modes(subject, obj, mode, allowed):
    assert access.blp_allows(subject, obj, mode) is allowed


@pytest.mark.parametrize(
    ("subject", "obj", "mode", "allowed"),
    [
        (SECRET, UNCLASSIFIED, "read", False),  # no read down: low data would taint
        (SECRET, TOP_SECRET_ALL, "read", True),
        (SECRET, UNCLASSIFIED, "write", True),  # write down is fine for integrity
        (UNCLASSIFIED, SECRET, "write", False),  # no write up
        (SECRET, UNCLASSIFIED, "invoke", True),
        (UNCLASSIFIED, SECRET, "invoke", False),
    ],
)
def test_biba_strict_integrity_is_the_dual(subject, obj, mode, allowed):
    assert access.biba_allows(subject, obj, mode) is allowed


def test_the_low_water_mark_drops_the_subject_to_what_it_has_read():
    trace = access.biba_low_water_mark(TOP_SECRET_ALL, [SECRET_NUCLEAR, TOP_SECRET_ALL, SECRET])
    assert trace == (TOP_SECRET_ALL, SECRET_NUCLEAR, SECRET_NUCLEAR, SECRET)


def test_level_and_mode_inputs_are_validated():
    with pytest.raises(ValueError):
        access.security_level(-1)
    with pytest.raises(TypeError):
        access.security_level(1, "NATO")
    with pytest.raises(ValueError, match="mode"):
        access.blp_allows(SECRET, SECRET, "observe")
    with pytest.raises(ValueError, match="mode"):
        access.biba_allows(SECRET, SECRET, "append")
    with pytest.raises(TypeError, match="SecurityLevel"):
        access.dominates(SECRET, 2)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        access.security_lattice(0, [])
