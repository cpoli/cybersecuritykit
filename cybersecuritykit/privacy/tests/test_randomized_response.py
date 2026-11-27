"""Warner's randomized response (1965)."""

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

privacy = csk.privacy


def test_truthful_design_reports_the_answers():
    answers = [True, False, True, True]
    result = privacy.randomized_response(answers, 1.0, seed=1)
    assert result.responses == tuple(answers)
    assert result.true_fraction == result.estimate == 0.75
    assert result.epsilon == math.inf


def test_warner_estimator_inverts_the_yes_rate():
    # Warner (1965): the yes rate is lambda = p pi + (1 - p)(1 - pi).
    answers = [True] * 300 + [False] * 700
    result = privacy.randomized_response(answers, 0.75, seed=7)
    yes = sum(result.responses) / 1000
    assert abs(result.yes_fraction - yes) < 1e-12
    assert abs(result.estimate - (yes - 0.25) / 0.5) < 1e-12
    assert abs(result.estimate - 0.3) < 3 * result.standard_error
    assert abs(result.epsilon - math.log(3)) < 1e-12


def test_warner_variance_formula():
    # pi (1 - pi) / n + p (1 - p) / (n (2p - 1)^2), Warner (1965).
    assert abs(privacy.warner_variance(0.3, 0.75, 100) - (0.21 / 100 + 0.1875 / 25)) < 1e-12
    assert privacy.warner_variance(0.5, 1.0, 4) == 0.0625


def test_low_p_designs_ask_the_complement():
    result = privacy.randomized_response([True] * 10, 0.0, seed=3)
    assert result.responses == (False,) * 10
    assert result.estimate == 1.0
    assert result.epsilon == math.inf


@settings(max_examples=25, deadline=None)
@given(st.floats(0.55, 0.95), st.integers(0, 10_000))
def test_estimate_is_unbiased_within_five_standard_errors(p, seed):
    answers = [i % 5 == 0 for i in range(2000)]
    result = privacy.randomized_response(answers, p, seed=seed)
    sd = math.sqrt(privacy.warner_variance(0.2, p, 2000))
    assert abs(result.estimate - 0.2) < 5 * sd
    assert result == privacy.randomized_response(answers, p, seed=seed)


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.randomized_response([True], 0.5), ValueError),
        (lambda: privacy.randomized_response([], 0.75), ValueError),
        (lambda: privacy.randomized_response([1], 0.75), TypeError),
        (lambda: privacy.randomized_response([True], 1.5), ValueError),
        (lambda: privacy.randomized_response([True], 0.75, seed=1.0), TypeError),
        (lambda: privacy.warner_variance(0.3, 0.5, 10), ValueError),
        (lambda: privacy.warner_variance(0.3, 0.75, 0), ValueError),
        (lambda: privacy.warner_variance(1.3, 0.75, 10), ValueError),
    ],
)
def test_randomized_response_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
