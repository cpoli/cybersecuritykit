"""Reconstructing a census block from its published tables (2018)."""

import pytest

import cybersecuritykit as csk

privacy = csk.privacy

R = privacy.Resident
BLOCK = (
    R(66, "F", "B"),
    R(84, "M", "B"),
    R(30, "M", "A"),
    R(36, "F", "A"),
    R(8, "F", "A"),
    R(18, "M", "B"),
    R(24, "F", "A"),
)


def stat(tables, group):
    return next(s for s in tables.stats if s.group == group)


def test_tables_publish_count_median_and_mean():
    tables = privacy.census_tables(BLOCK)
    assert [s.group for s in tables.stats] == ["total", "F", "M", "A", "B", "FA", "FB", "MA", "MB"]
    assert (stat(tables, "total").count, stat(tables, "total").median) == (7, 30)
    assert stat(tables, "total").mean == 38.0
    assert (stat(tables, "F").median, stat(tables, "F").mean) == (30.0, 33.5)
    assert (stat(tables, "A").median, stat(tables, "A").mean) == (27.0, 24.5)
    assert (stat(tables, "B").count, stat(tables, "B").median) == (3, 66)
    empty = stat(privacy.census_tables((R(40, "F", "A"),)), "M")
    assert (empty.count, empty.median, empty.mean) == (0, None, None)


def test_small_block_is_reconstructed_uniquely():
    block = (R(10, "F", "A"), R(20, "M", "B"), R(40, "F", "B"))
    result = privacy.census_reconstruct(privacy.census_tables(block), max_age=90)
    assert result.solutions == (tuple(sorted(block)),)
    assert not result.truncated


def test_every_solution_reproduces_the_tables_and_includes_the_truth():
    tables = privacy.census_tables(BLOCK)
    result = privacy.census_reconstruct(tables, max_age=90)
    assert tuple(sorted(BLOCK)) in result.solutions
    for solution in result.solutions:
        assert privacy.census_tables(solution) == tables
    assert len(set(result.solutions)) == len(result.solutions)
    assert len(result.solutions) == 19
    women = tuple(sorted(r for r in BLOCK if r.sex == "F"))
    for solution in result.solutions:
        assert tuple(r for r in solution if r.sex == "F") == women


def test_limit_truncates_the_search():
    result = privacy.census_reconstruct(privacy.census_tables(BLOCK), max_age=90, limit=1)
    assert len(result.solutions) == 1 and result.truncated


def test_inconsistent_tables_have_no_solution():
    tables = privacy.census_tables(BLOCK)
    lie = privacy.CensusTables(
        tuple(
            privacy.CensusStat(s.group, s.count, s.median, 90.0) if s.group == "B" else s
            for s in tables.stats
        )
    )
    assert privacy.census_reconstruct(lie, max_age=90).solutions == ()


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.census_tables(()), ValueError),
        (lambda: privacy.census_tables((R(30, "X", "A"),)), ValueError),
        (lambda: privacy.census_tables((R(30, "F", "C"),)), ValueError),
        (lambda: privacy.census_tables((R(-1, "F", "A"),)), ValueError),
        (lambda: privacy.census_reconstruct(privacy.census_tables(BLOCK), max_age=0), ValueError),
        (lambda: privacy.census_reconstruct(privacy.census_tables(BLOCK), limit=0), ValueError),
        (lambda: privacy.census_reconstruct(privacy.CensusTables(()), max_age=9), ValueError),
    ],
)
def test_census_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
