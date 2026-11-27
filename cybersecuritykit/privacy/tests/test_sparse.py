"""De-anonymizing a sparse ratings release (Narayanan and Shmatikov, 2008)."""

import math

import pytest

import cybersecuritykit as csk

privacy = csk.privacy

DATA = privacy.synthetic_ratings(500, 400, seed=1)


def test_ratings_are_seeded_sparse_and_long_tailed():
    assert len(DATA.records) == 500 and DATA.items == 400
    for record in DATA.records[:20]:
        assert len(record) == 20 and len({r.item for r in record}) == 20
        assert all(1 <= r.stars <= 5 and 0 <= r.day < 365 for r in record)
    support = privacy.item_support(DATA)
    assert support[0] > 5 * support[-1]
    assert privacy.synthetic_ratings(500, 400, seed=1) == DATA


def test_auxiliary_information_is_a_noisy_subset_of_the_record():
    aux = privacy.auxiliary_information(DATA, 7, 6, seed=2, star_error=1, day_error=14)
    truth = {r.item: r for r in DATA.records[7]}
    assert len(aux) == 6
    for a in aux:
        assert abs(a.stars - truth[a.item].stars) <= 1 and abs(a.day - truth[a.item].day) <= 14


def test_rare_items_weigh_more():
    # wt(i) = 1 / log(1 + |supp(i)|): matching a rare item says more.
    support = privacy.item_support(DATA)
    record = sorted(DATA.records[3], key=lambda r: support[r.item])
    rare, popular = record[0], record[-1]
    s_pop = privacy.sparse_deanonymize(DATA, [popular]).scores[3]
    s_rare = privacy.sparse_deanonymize(DATA, [rare]).scores[3]
    assert abs(s_pop - 1 / math.log(1 + support[popular.item])) < 1e-12
    assert s_rare > s_pop


def test_eight_noisy_ratings_identify_almost_everyone():
    hits = 0
    for user in range(0, 500, 10):
        aux = privacy.auxiliary_information(DATA, user, 8, seed=user)
        match = privacy.sparse_deanonymize(DATA, aux)
        hits += match.match == user
        assert match.match in (user, None)
    assert hits >= 45


def test_eccentricity_rejects_a_stranger():
    stranger = [privacy.Rating(i, 3, 100) for i in (390, 391, 392)]
    match = privacy.sparse_deanonymize(DATA, stranger)
    assert match.match is None and match.eccentricity < 1.5


def test_unrated_items_score_nothing():
    lone = privacy.synthetic_ratings(3, 50, seed=4, ratings_per_user=2)
    unrated = next(i for i in range(50) if privacy.item_support(lone)[i] == 0)
    match = privacy.sparse_deanonymize(lone, [privacy.Rating(unrated, 3, 10)])
    assert match.scores == (0.0, 0.0, 0.0) and match.eccentricity == 0.0 and match.match is None


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.synthetic_ratings(1, 50), ValueError),
        (lambda: privacy.synthetic_ratings(5, 10, ratings_per_user=11), ValueError),
        (lambda: privacy.auxiliary_information(DATA, 500, 3), ValueError),
        (lambda: privacy.auxiliary_information(DATA, 0, 21), ValueError),
        (lambda: privacy.sparse_deanonymize(DATA, []), ValueError),
        (lambda: privacy.sparse_deanonymize(DATA, [privacy.Rating(400, 3, 1)]), ValueError),
        (lambda: privacy.sparse_deanonymize(DATA, [privacy.Rating(1, 3, 1)], phi=0.0), ValueError),
    ],
)
def test_sparse_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
