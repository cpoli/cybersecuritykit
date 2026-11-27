"""RAPPOR (Erlingsson, Pihur and Korolova, 2014)."""

import math
import random

import pytest

import cybersecuritykit as csk

privacy = csk.privacy

PAGES = ("alpha.test", "bravo.test", "charlie.test", "delta.test", "echo.test")


def population(n, seed=0):
    rng = random.Random(seed)
    return [rng.choices(PAGES, weights=[50, 25, 15, 10, 0])[0] for _ in range(n)]


def test_bloom_filter_sets_at_most_h_bits():
    mask = privacy.bloom_filter("alpha.test", 32, 2)
    assert 1 <= bin(mask).count("1") <= 2 and mask < 2**32
    assert mask == privacy.bloom_filter("alpha.test", 32, 2)
    assert mask != privacy.bloom_filter("bravo.test", 32, 2)


def test_without_noise_reports_are_bloom_filters_and_decoding_is_exact():
    values = population(200)
    reports = privacy.rappor_encode(values, bits=32, hashes=2, f=0.0, p=0.0, q=1.0, seed=1)
    assert reports.reports == tuple(privacy.bloom_filter(v, 32, 2) for v in values)
    estimate = privacy.rappor_decode(reports, PAGES)
    for page, e in zip(estimate.candidates, estimate.estimates, strict=False):
        assert abs(e - values.count(page)) < 1e-6
    assert reports.epsilon == math.inf


def test_bit_counts_are_debiased():
    # E[c_i] = (p + f q / 2 - f p / 2) N + (1 - f)(q - p) t_i, Erlingsson et al. (2014).
    values = population(4000, seed=2)
    reports = privacy.rappor_encode(values, bits=32, hashes=2, f=0.5, p=0.5, q=0.75, seed=3)
    estimate = privacy.rappor_decode(reports, PAGES)
    n = len(values)
    for i, (c, t) in enumerate(zip(estimate.counts, estimate.bloom_estimates, strict=False)):
        assert sum((r >> i) & 1 for r in reports.reports) == c
        assert abs(t - (c - (0.5 + 0.5 * 0.75 / 2 - 0.5 * 0.5 / 2) * n) / (0.5 * 0.25)) < 1e-6
    shares = dict(zip(estimate.candidates, estimate.estimates, strict=False))
    assert abs(shares["alpha.test"] / n - 0.5) < 0.1
    assert abs(shares["echo.test"] / n) < 0.1


def test_permanent_randomized_response_epsilon():
    # eps_inf = 2 h ln((1 - f/2) / (f/2)).
    reports = privacy.rappor_encode(["a.test"], bits=16, hashes=2, f=0.5, seed=1)
    assert abs(reports.epsilon - 4 * math.log(3)) < 1e-12


def test_colliding_candidates_cannot_be_decoded():
    reports = privacy.rappor_encode(["a.test"] * 10, bits=8, hashes=1, f=0.0, p=0.0, q=1.0)
    with pytest.raises(ValueError, match="distinguish"):
        privacy.rappor_decode(reports, ["a.test", "a.test"])


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.bloom_filter("a", 0, 1), ValueError),
        (lambda: privacy.bloom_filter("a", 8, 0), ValueError),
        (lambda: privacy.bloom_filter(1, 8, 1), TypeError),
        (lambda: privacy.rappor_encode([], seed=1), ValueError),
        (lambda: privacy.rappor_encode(["a"], f=1.0), ValueError),
        (lambda: privacy.rappor_encode(["a"], p=0.5, q=0.5), ValueError),
        (lambda: privacy.rappor_decode(privacy.rappor_encode(["a"]), []), ValueError),
    ],
)
def test_rappor_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
