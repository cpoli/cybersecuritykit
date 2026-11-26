"""Property tests for cybersecuritykit.risk."""

import math

from hypothesis import example, given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

rk = csk.risk
unit = st.floats(0.0, 1.0)
open_unit = st.floats(0.01, 0.99)


@given(st.lists(unit, min_size=2, max_size=5), st.sampled_from(["and", "or"]))
def test_gate_probability_lies_between_independent_bounds(ps, kind):
    events = tuple(rk.BasicEvent(f"e{i}") for i in range(len(ps)))
    result = rk.fault_tree_analysis(
        rk.Gate(kind, events), {e.name: p for e, p in zip(events, ps, strict=True)}
    )
    if kind == "and":
        assert result.probability <= min(ps) + 1e-12
    else:
        assert max(ps) - 1e-12 <= result.probability <= result.rare_event_bound + 1e-12


@given(st.floats(0.0, 10.0))
@example(1.19e-7)
def test_cvss_roundup_is_the_smallest_tenth_not_below_the_value(x):
    # CVSS v3.1 Roundup first rounds to five decimals, so inputs below 5e-6 may round down.
    up = rk.cvss_roundup(x)
    assert x - 5e-6 <= up < x + 0.1 + 1e-9
    assert abs(up * 10 - round(up * 10)) < 1e-9


metric = st.sampled_from
vectors = st.builds(
    lambda *parts: "CVSS:3.1/" + "/".join(parts),
    metric(["AV:N", "AV:A", "AV:L", "AV:P"]),
    metric(["AC:L", "AC:H"]),
    metric(["PR:N", "PR:L", "PR:H"]),
    metric(["UI:N", "UI:R"]),
    metric(["S:U", "S:C"]),
    metric(["C:H", "C:L", "C:N"]),
    metric(["I:H", "I:L", "I:N"]),
    metric(["A:H", "A:L", "A:N"]),
)


@given(vectors)
def test_cvss_scores_lie_in_zero_to_ten_and_need_some_impact(vector):
    result = rk.cvss_base_score(vector)
    assert 0 <= result.base_score <= 10
    no_impact = all(f"/{m}:N" in vector for m in "CIA")
    assert (result.base_score == 0) == no_impact


@given(
    open_unit,
    st.floats(1.0, 1e6),
    st.floats(1e-4, 1.0),
    st.floats(0.1, 3.0),
    st.sampled_from(["I", "II"]),
)
def test_gordon_loeb_never_invests_more_than_a_third_of_expected_loss(v, loss, alpha, beta, cls):
    # The 1/e rule: z* <= vL/e for both breach classes.
    result = rk.gordon_loeb(v, loss, alpha, beta, cls)
    assert result.investment <= result.bound * (1 + 1e-9)
    assert result.net_benefit >= -1e-9


@given(st.integers(1, 40), open_unit, st.floats(0.0, 0.95))
def test_claims_distribution_is_a_probability_distribution(n, p, rho):
    claims = rk.claims_distribution(n, p, rho)
    assert len(claims) == n + 1
    assert abs(math.fsum(claims) - 1) < 1e-9
    assert abs(math.fsum(k * c for k, c in enumerate(claims)) - n * p) < 1e-6 * max(1, n)


@given(st.dictionaries(st.sampled_from(rk.KILL_CHAIN_PHASES), unit), st.integers(0, 2**32))
@settings(max_examples=30)
def test_every_kill_chain_attempt_is_stopped_once_or_succeeds(detection, seed):
    result = rk.kill_chain(detection, attempts=50, seed=seed)
    assert sum(result.stopped.values()) + result.successes == 50


@given(unit, unit, unit)
def test_bayesian_attack_graph_without_evidence_has_posterior_equal_to_prior(a, b, edge):
    shell = rk.BAGNode("shell", "or", {"phish": edge, "vpn": edge})
    root = rk.BAGNode("root", "and", {"shell": edge, "vpn": 1.0})
    result = rk.bayesian_attack_graph([shell, root], {"phish": a, "vpn": b})
    for name, p in result.unconditional.items():
        assert abs(result.posterior[name] - p) < 1e-12
    assert result.unconditional["root"] <= result.unconditional["shell"] + 1e-12


@given(
    st.lists(st.floats(1.1, 20.0), min_size=2, max_size=5),
    st.lists(st.floats(0.5, 2.0), min_size=5, max_size=5),
    st.sampled_from(["total effort", "weakest link", "best shot"]),
)
def test_nash_security_never_exceeds_the_social_optimum(values, costs, technology):
    result = rk.free_riding(values, costs[: len(values)], technology)
    assert result.nash_level <= result.optimal_level + 1e-9
    assert result.nash_welfare <= result.optimal_welfare + 1e-9


magnitudes = st.tuples(*[st.floats(0.1, 10.0)] * 4)


@given(st.lists(magnitudes, min_size=2, max_size=4), st.floats(0.5, 3.0))
def test_stackelberg_commitment_beats_uniform_coverage(raw, resources):
    # Covered targets reward the defender (+) and punish the attacker (-), uncovered ones not.
    targets = [
        rk.TargetPayoffs(f"t{i}", dc, -du, -ac, au) for i, (dc, du, ac, au) in enumerate(raw)
    ]
    result = rk.stackelberg_security(targets, resources)
    assert sum(result.coverage.values()) <= min(resources, len(targets)) + 1e-9
    assert all(0 <= c <= 1 for c in result.coverage.values())
    assert result.defender_utility >= result.uniform_defender_utility - 1e-6
