"""Detecting an individual in a pooled genomic mixture (Homer et al., 2008)."""

import math

import pytest

import cybersecuritykit as csk

privacy = csk.privacy

FREQ = privacy.population_frequencies(3000, seed=1)
POOL = privacy.sample_genotypes(FREQ, 40, seed=2)
REFERENCE = privacy.pool_frequencies(privacy.sample_genotypes(FREQ, 200, seed=3))
MIXTURE = privacy.pool_frequencies(POOL)
OUTSIDERS = privacy.sample_genotypes(FREQ, 40, seed=4)


def test_genotypes_are_allele_fractions():
    assert len(FREQ) == 3000 and all(0.05 <= f <= 0.95 for f in FREQ)
    assert all(set(g) <= {0.0, 0.5, 1.0} for g in POOL)
    assert abs(sum(MIXTURE) / 3000 - sum(FREQ) / 3000) < 0.01


def test_homer_statistic_by_hand():
    # D_j = |Y_j - Pop_j| - |Y_j - M_j|; T = mean(D) / (sd(D) / sqrt(s)).
    test = privacy.homer_test((1.0, 0.0, 0.5), (0.8, 0.1, 0.5), (0.5, 0.5, 0.4))
    d = [0.5 - 0.2, 0.5 - 0.1, 0.1 - 0.0]
    mean = sum(d) / 3
    sd = math.sqrt(sum((x - mean) ** 2 for x in d) / 2)
    assert abs(test.mean_distance - mean) < 1e-12
    assert abs(test.t_statistic - mean / (sd / math.sqrt(3))) < 1e-12


def test_members_of_the_pool_stand_out():
    member_t = [privacy.homer_test(g, MIXTURE, REFERENCE).t_statistic for g in POOL]
    outsider_t = [privacy.homer_test(g, MIXTURE, REFERENCE).t_statistic for g in OUTSIDERS]
    assert min(member_t) > 3.0
    assert abs(sum(outsider_t) / len(outsider_t)) < 1.0
    assert all(privacy.homer_test(g, MIXTURE, REFERENCE).member for g in POOL)
    assert sum(privacy.homer_test(g, MIXTURE, REFERENCE).member for g in OUTSIDERS) <= 2


def test_bigger_pools_dilute_the_signal():
    big = privacy.sample_genotypes(FREQ, 400, seed=5)
    target = big[0]
    small = privacy.pool_frequencies(big[:40])
    large = privacy.pool_frequencies(big)
    assert (
        privacy.homer_test(target, large, REFERENCE).t_statistic
        < privacy.homer_test(target, small, REFERENCE).t_statistic
    )


def test_identical_distances_have_no_spread():
    test = privacy.homer_test((0.5, 0.5), (0.5, 0.5), (0.5, 0.5))
    assert test.t_statistic == 0.0 and not test.member


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.population_frequencies(1), ValueError),
        (lambda: privacy.sample_genotypes(FREQ, 0), ValueError),
        (lambda: privacy.sample_genotypes((1.5, 0.5), 3), ValueError),
        (lambda: privacy.pool_frequencies(()), ValueError),
        (lambda: privacy.homer_test((0.5,), (0.5, 0.5), (0.5, 0.5)), ValueError),
        (lambda: privacy.homer_test((0.5,), (0.5,), (0.5,)), ValueError),
    ],
)
def test_genomic_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
