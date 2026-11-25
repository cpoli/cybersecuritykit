"""Breakthrough APIs of cybersecuritykit.risk checked against worked examples and published vectors."""

import math

import pytest

import cybersecuritykit as csk

rk = csk.risk
A, B, C = rk.BasicEvent("A"), rk.BasicEvent("B"), rk.BasicEvent("C")


# --- 1961: fault trees -------------------------------------------------------------------


def test_fault_tree_and_or_gates_multiply_and_complement():
    assert rk.fault_tree_analysis(rk.Gate("and", (A, B)), {"A": 0.1, "B": 0.2}).probability == (
        pytest.approx(0.02)
    )
    result = rk.fault_tree_analysis(rk.Gate("or", (A, B)), {"A": 0.1, "B": 0.2})
    assert result.probability == pytest.approx(0.28)
    assert result.cut_sets == (frozenset({"A"}), frozenset({"B"}))


def test_fault_tree_with_a_repeated_event_is_exact_where_the_rare_event_sum_is_not():
    # TOP = (A and B) or (A and C) = A and (B or C): 0.5 * 0.75 exactly.
    top = rk.Gate("or", (rk.Gate("and", (A, B)), rk.Gate("and", (A, C))))
    result = rk.fault_tree_analysis(top, {"A": 0.5, "B": 0.5, "C": 0.5})
    assert result.probability == pytest.approx(0.375)
    assert result.rare_event_bound == pytest.approx(0.5)
    assert result.cut_sets == (frozenset({"A", "B"}), frozenset({"A", "C"}))
    assert result.events == ("A", "B", "C")


def test_minimal_cut_sets_absorb_supersets():
    top = rk.Gate("or", (A, rk.Gate("and", (A, B)), rk.Gate("and", (B, C))))
    assert rk.minimal_cut_sets(top) == (frozenset({"A"}), frozenset({"B", "C"}))
    assert rk.minimal_cut_sets(A) == (frozenset({"A"}),)


# --- 1999: attack trees ------------------------------------------------------------------


def _safe_tree():
    # Schneier's safe: pick the lock, or learn the combination by bribing or eavesdropping.
    pick, cut = rk.BasicEvent("pick lock"), rk.BasicEvent("cut open")
    bribe = rk.BasicEvent("bribe")
    listen, persuade = rk.BasicEvent("listen"), rk.BasicEvent("get target to state combo")
    eavesdrop = rk.Gate("and", (listen, persuade))
    learn = rk.Gate("or", (bribe, eavesdrop))
    return rk.Gate("or", (pick, learn, cut))


SAFE_COSTS = {
    "pick lock": 30.0,
    "cut open": 10.0,
    "bribe": 20.0,
    "listen": 20.0,
    "get target to state combo": 40.0,
}


def test_cheapest_attack_on_schneiers_safe_is_cutting_it_open():
    result = rk.cheapest_attack(_safe_tree(), SAFE_COSTS)
    assert result.attack == frozenset({"cut open"}) and result.cost == 10
    costs = [s.cost for s in result.scenarios]
    assert costs == sorted(costs) == [10, 20, 30, 60]


def test_impossible_leaves_remove_their_scenarios():
    result = rk.cheapest_attack(_safe_tree(), SAFE_COSTS, impossible={"cut open", "bribe"})
    assert result.attack == frozenset({"pick lock"}) and result.cost == 30
    assert [s.possible for s in result.scenarios] == [False, False, True, True]
    blocked = rk.cheapest_attack(rk.Gate("and", (A, B)), {"A": 1.0, "B": 1.0}, impossible={"A"})
    assert blocked.attack is None and math.isinf(blocked.cost)


def test_shared_leaf_in_an_attack_is_paid_for_once():
    tree = rk.Gate("and", (rk.Gate("or", (A, B)), rk.Gate("or", (A, C))))
    result = rk.cheapest_attack(tree, {"A": 5.0, "B": 4.0, "C": 4.0})
    assert result.attack == frozenset({"A"}) and result.cost == 5


# --- 1979: annual loss expectancy (FIPS PUB 65) ------------------------------------------


def test_ale_is_asset_value_times_exposure_times_rate():
    fire = rk.Threat("fire", asset_value=100_000, exposure_factor=0.25, annual_rate=0.2)
    flood = rk.Threat("flood", asset_value=100_000, exposure_factor=1.0, annual_rate=0.01)
    result = rk.annual_loss_expectancy([fire, flood])
    assert result.single_loss["fire"] == 25_000
    assert result.annual_loss["fire"] == pytest.approx(5_000)
    assert result.annual_loss["flood"] == pytest.approx(1_000)
    assert result.total == pytest.approx(6_000)


def test_safeguard_is_worth_its_cost_when_it_cuts_ale_by_more():
    before = [rk.Threat("fire", 100_000, 0.25, 0.2)]
    after = [rk.Threat("fire", 100_000, 0.25, 0.05)]
    value = rk.safeguard_value(before, after, annual_cost=2_000)
    assert value.ale_before == pytest.approx(5_000)
    assert value.ale_after == pytest.approx(1_250)
    assert value.net_benefit == pytest.approx(1_750)
    assert value.return_on_investment == pytest.approx(0.875)
    assert value.worthwhile
    assert not rk.safeguard_value(before, after, annual_cost=4_000).worthwhile


# --- 2000: windows of vulnerability ------------------------------------------------------


def test_no_intrusions_before_disclosure_and_most_after_the_patch():
    window = rk.vulnerability_window(
        hosts=1_000, disclosure_day=10, patch_day=20, script_day=60, days=200, seed=7
    )
    assert window.days == tuple(range(200))
    assert sum(window.intrusions[:10]) == 0
    assert window.unpatched[20] == 1_000 and window.unpatched[50] < 1_000
    assert window.peak_day >= 60
    assert window.after_patch_fraction > 0.9
    assert rk.vulnerability_window(1_000, 10, 20, 60, 200, seed=7) == window


def test_patching_faster_shrinks_the_window():
    slow = rk.vulnerability_window(1_000, 10, 20, 60, 200, patch_rate=0.005, seed=1)
    fast = rk.vulnerability_window(1_000, 10, 20, 60, 200, patch_rate=0.1, seed=1)
    assert sum(fast.intrusions) < sum(slow.intrusions) / 5


# --- 2002: attack graphs -----------------------------------------------------------------

X = rk.Exploit
NETWORK = (
    X("sshd overflow on web.example.test", {"access:web"}, {"root:web"}),
    X("ftp .rhosts on web.example.test", {"access:web"}, {"trust:web"}),
    X("rsh login on web.example.test", {"trust:web"}, {"user:web"}),
    X("local overflow on web.example.test", {"user:web"}, {"root:web"}),
    X("pivot to db.example.test", {"root:web"}, {"access:db"}),
    X("sql injection on db.example.test", {"access:db"}, {"root:db"}),
)


def test_attack_graph_of_a_chain_has_one_path():
    chain = (X("a", {"start"}, {"mid"}), X("b", {"mid"}, {"goal"}))
    graph = rk.attack_graph({"start"}, chain, "goal")
    assert graph.states == (
        frozenset({"start"}),
        frozenset({"start", "mid"}),
        frozenset({"start", "mid", "goal"}),
    )
    assert [(e.source, e.target, e.exploit) for e in graph.edges] == [(0, 1, "a"), (1, 2, "b")]
    assert graph.goal_states == (2,) and graph.paths == 1 and graph.reachable


def test_attack_graph_finds_both_routes_to_the_database():
    graph = rk.attack_graph({"access:web"}, NETWORK, "root:db")
    assert graph.reachable and graph.paths >= 2
    assert graph.goal_states and all("root:db" in graph.states[i] for i in graph.goal_states)
    unreachable = rk.attack_graph({"access:web"}, NETWORK[:4], "root:db")
    assert not unreachable.reachable and unreachable.paths == 0


def test_minimal_critical_sets_cut_every_route():
    sets = rk.minimal_critical_sets({"access:web"}, NETWORK, "root:db", max_size=2)
    sshd, ftp, rsh, local = (e.name for e in NETWORK[:4])
    assert sets == (
        frozenset({"pivot to db.example.test"}),
        frozenset({"sql injection on db.example.test"}),
        frozenset({sshd, ftp}),
        frozenset({sshd, local}),
        frozenset({sshd, rsh}),
    )


# --- 2002: Gordon-Loeb -------------------------------------------------------------------


def _grid_optimum(v, loss, alpha, beta, breach_class):
    grid = [i / 10 for i in range(5_001)]
    return max(
        grid,
        key=lambda z: (v - rk.breach_probability(z, v, alpha, beta, breach_class)) * loss - z,
    )


@pytest.mark.parametrize("breach_class", ["I", "II"])
def test_gordon_loeb_optimum_maximizes_net_benefit_below_one_over_e(breach_class):
    result = rk.gordon_loeb(0.5, 1_000, alpha=0.01, beta=1.0, breach_class=breach_class)
    assert abs(result.investment - _grid_optimum(0.5, 1_000, 0.01, 1.0, breach_class)) < 0.1
    assert result.bound == pytest.approx(500 / math.e)
    assert result.investment < result.bound


def test_gordon_loeb_class_one_closed_form():
    # z* = (sqrt(alpha * beta * v * L) - 1) / alpha = 100 (sqrt 5 - 1).
    result = rk.gordon_loeb(0.5, 1_000, alpha=0.01)
    assert result.investment == pytest.approx(100 * (math.sqrt(5) - 1))
    assert result.breach_probability == pytest.approx(0.5 / math.sqrt(5))
    expected = (0.5 - 0.5 / math.sqrt(5)) * 1_000 - result.investment
    assert result.net_benefit == pytest.approx(expected)


def test_gordon_loeb_invests_nothing_when_protection_is_too_dear():
    assert rk.gordon_loeb(0.5, 100, alpha=0.01).investment == 0
    assert rk.gordon_loeb(0.99, 100, alpha=0.001, breach_class="II").investment == 0


# --- 2003: interdependent security -------------------------------------------------------


def test_interdependent_security_payoffs_and_equilibria():
    # p = 0.1, q = 0.5, L = 1000: investing is an equilibrium iff c <= pL = 100,
    # not investing iff c >= p(1 - q)L = 50.
    low = rk.interdependent_security(0.1, 0.5, 1_000, cost=40)
    assert low.costs["IN"] == pytest.approx((540, 100))
    assert low.costs["NN"] == pytest.approx((550, 550))
    assert low.equilibria == ("II",) and low.social_optimum == "II"
    assert rk.interdependent_security(0.1, 0.5, 1_000, cost=75).equilibria == ("II", "NN")
    high = rk.interdependent_security(0.1, 0.5, 1_000, cost=120)
    assert high.equilibria == ("NN",) and high.social_optimum == "II"


# --- 2004: free riding and the three technologies ----------------------------------------


def test_total_effort_leaves_it_to_the_keenest_player():
    result = rk.free_riding([4, 2, 1], [1, 1, 1], "total effort")
    assert result.nash_efforts == pytest.approx((math.log(4), 0, 0))
    assert result.nash_level == pytest.approx(math.log(4))
    assert result.optimal_level == pytest.approx(math.log(7))
    assert result.nash_welfare == pytest.approx(7 * 0.75 - math.log(4))
    assert result.optimal_welfare == pytest.approx(6 - math.log(7))


def test_weakest_link_is_held_back_by_the_least_keen_player():
    result = rk.free_riding([4, 2, 1], [1, 1, 1], "weakest link")
    assert result.nash_efforts == (0, 0, 0) and result.nash_level == 0
    assert result.optimal_efforts == pytest.approx((math.log(7 / 3),) * 3)


def test_best_shot_is_supplied_by_one_player():
    result = rk.free_riding([4, 2, 1], [4, 1, 1], "best shot")
    assert result.nash_efforts == pytest.approx((0, math.log(2), 0))
    assert result.optimal_efforts == pytest.approx((0, math.log(7), 0))


# --- 2005: CVSS --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("vector", "score", "severity"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),  # Heartbleed
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High"),  # Dirty COW
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),  # CVE-2013-1937
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"),
    ],
)
def test_cvss_base_scores_match_published_vectors(vector, score, severity):
    result = rk.cvss_base_score(vector)
    assert result.base_score == score and result.severity == severity
    assert result.metrics["AV"] in {"N", "L"}


def test_cvss_roundup_follows_the_specification_examples():
    assert rk.cvss_roundup(4.02) == 4.1
    assert rk.cvss_roundup(4.00) == 4.0
    assert rk.cvss_roundup(0.1 + 0.2) == 0.3


# --- 2005: cyber-insurance and correlated risk -------------------------------------------


def test_uncorrelated_claims_are_binomial():
    result = rk.cyber_insurance(10, 0.1, correlation=0.0, loss=1.0, risk_aversion=1.0)
    assert result.claims[0] == pytest.approx(0.9**10)
    assert result.claims[1] == pytest.approx(10 * 0.1 * 0.9**9)
    assert sum(result.claims) == pytest.approx(1)


def test_correlation_fattens_the_claims_tail_and_kills_the_market():
    one = rk.cyber_insurance(1, 0.3, correlation=0.6, loss=1.0, risk_aversion=1.0)
    assert one.claims == pytest.approx((0.7, 0.3))
    calm = rk.cyber_insurance(100, 0.05, correlation=0.0, loss=1.0, risk_aversion=2.0)
    stormy = rk.cyber_insurance(100, 0.05, correlation=0.3, loss=1.0, risk_aversion=2.0)
    mean = sum(k * pk for k, pk in enumerate(stormy.claims))
    assert mean == pytest.approx(5)
    assert calm.premium == pytest.approx(0.11)  # the 99% quantile of Binomial(100, 0.05) is 11
    assert calm.willingness_to_pay == pytest.approx(math.log(0.95 + 0.05 * math.e**2) / 2)
    assert calm.market_exists and not stormy.market_exists
    assert stormy.premium > calm.premium


# --- 2006: FAIR --------------------------------------------------------------------------


def test_fair_with_fixed_inputs_is_a_compound_poisson_loss():
    result = rk.fair_simulation((2, 2, 2), (0.5, 0.5, 0.5), (1_000, 1_000, 1_000), years=20_000)
    assert abs(result.mean - 1_000) < 30
    assert abs(result.exceedance(0) - (1 - math.exp(-1))) < 0.01
    assert result.exceedance(10**9) == 0


def test_fair_mean_is_the_product_of_the_pert_means():
    # PERT means: (1 + 8 + 9) / 6 = 3, (0.1 + 0.8 + 0.3) / 6 = 0.2, (100 + 1600 + 1300) / 6 = 500.
    result = rk.fair_simulation((1, 2, 9), (0.1, 0.2, 0.3), (100, 400, 1_300), years=40_000, seed=3)
    assert abs(result.mean / 300 - 1) < 0.05
    assert result.percentiles[50] <= result.percentiles[90] <= result.percentiles[99]
    assert result == rk.fair_simulation((1, 2, 9), (0.1, 0.2, 0.3), (100, 400, 1_300), 40_000, 3)


# --- 2008: Stackelberg security games ----------------------------------------------------


GATES = (
    rk.TargetPayoffs("terminal 1", 1, -5, -1, 5),
    rk.TargetPayoffs("terminal 2", 2, -2, -1, 2),
)


def test_strong_stackelberg_equilibrium_of_two_targets():
    # Worked by hand: covering (2/3, 1/3) leaves the attacker 1 at either target;
    # he breaks the tie for the defender and attacks terminal 2.
    result = rk.stackelberg_security(GATES, resources=1)
    assert result.coverage["terminal 1"] == pytest.approx(2 / 3, abs=1e-6)
    assert result.coverage["terminal 2"] == pytest.approx(1 / 3, abs=1e-6)
    assert result.attacked == "terminal 2"
    assert result.defender_utility == pytest.approx(-2 / 3, abs=1e-6)
    assert result.attacker_utility == pytest.approx(1, abs=1e-6)


def test_randomized_coverage_beats_uniform_coverage():
    # Uniform 1/2 each: the attacker hits terminal 1 for 2, the defender gets -2.
    result = rk.stackelberg_security(GATES, resources=1)
    assert result.uniform_defender_utility == pytest.approx(-2)
    assert result.defender_utility > result.uniform_defender_utility


# --- 2009: rational rejection of security advice -----------------------------------------


def test_one_minute_a_day_for_every_us_adult_online_costs_about_16_billion():
    # Herley: 180 million users, time valued at twice the US minimum wage ($7.25/h).
    result = rk.security_advice_value(
        180e6, minutes_per_day=1, hourly_value=14.5, annual_loss_avoided=60e6
    )
    assert result.user_cost == pytest.approx(180e6 * 365 * 14.5 / 60)
    assert result.ratio == pytest.approx(result.user_cost / 60e6)
    assert result.break_even_minutes == pytest.approx(60e6 / (180e6 * 365 * 14.5 / 60))
    assert not result.worthwhile


# --- 2011: the cyber kill chain ----------------------------------------------------------


def test_kill_chain_success_is_the_product_of_misses():
    assert len(rk.KILL_CHAIN_PHASES) == 7
    result = rk.kill_chain({"delivery": 0.5, "command and control": 0.5}, attempts=8_000, seed=5)
    assert result.analytic_success == pytest.approx(0.25)
    assert abs(result.success_rate - 0.25) < 0.02
    assert result.stopped["reconnaissance"] == 0
    assert sum(result.stopped.values()) + result.successes == 8_000


def test_a_certain_detection_stops_every_attempt_at_that_phase():
    result = rk.kill_chain({"installation": 1.0}, attempts=100)
    assert result.stopped["installation"] == 100 and result.successes == 0


# --- 2012: Bayesian attack graphs --------------------------------------------------------


def test_bayesian_attack_graph_chain_by_hand():
    nodes = [
        rk.BAGNode("user on web", "or", {"internet": 0.8}),
        rk.BAGNode("root on db", "and", {"internet": 0.5, "user on web": 0.5}),
    ]
    result = rk.bayesian_attack_graph(nodes, {"internet": 0.5})
    assert result.unconditional["user on web"] == pytest.approx(0.4)
    assert result.unconditional["root on db"] == pytest.approx(0.1)
    seen = rk.bayesian_attack_graph(nodes, {"internet": 0.5}, evidence={"user on web": False})
    assert seen.posterior["internet"] == pytest.approx(1 / 6)
    assert seen.posterior["user on web"] == 0


def test_bayesian_or_node_with_two_routes():
    node = rk.BAGNode("shell", "or", {"phish": 1.0, "vpn bug": 1.0})
    result = rk.bayesian_attack_graph([node], {"phish": 0.5, "vpn bug": 0.5})
    assert result.unconditional["shell"] == pytest.approx(0.75)
    given = rk.bayesian_attack_graph([node], {"phish": 0.5, "vpn bug": 0.5}, {"shell": True})
    assert given.posterior["phish"] == pytest.approx(2 / 3)


# --- 2016: heavy-tailed breach sizes -----------------------------------------------------


def test_breach_fit_on_two_points_by_hand():
    result = rk.breach_size_fit([1.0, math.e])
    assert result.xmin == 1 and result.power_law_alpha == pytest.approx(3)
    assert result.lognormal_mu == pytest.approx(0.5)
    assert result.lognormal_sigma == pytest.approx(0.5)


def test_lognormal_breaches_are_told_apart_from_a_power_law():
    lognormal = rk.breach_size_fit(rk.synthetic_breach_sizes(2_000, "lognormal", seed=2))
    assert lognormal.preferred == "lognormal" and lognormal.p_value < 0.05
    assert abs(lognormal.lognormal_mu - 10) < 0.2
    pareto = rk.breach_size_fit(rk.synthetic_breach_sizes(2_000, "power law", seed=2))
    assert pareto.preferred == "power law" and pareto.p_value < 0.05
    assert abs(pareto.power_law_alpha - 2) < 0.1


# --- 2019: EPSS --------------------------------------------------------------------------


def test_coverage_and_efficiency_by_hand():
    assert rk.coverage_efficiency([True, True, False, False], [True, False, True, False]) == (
        0.5,
        0.5,
    )


def test_epss_prioritizes_better_than_cvss_on_synthetic_vulnerabilities():
    vulns = rk.synthetic_vulnerabilities(4_000, seed=11)
    result = rk.epss(vulns, threshold=0.1)
    assert result.weights["exploit code"] > 0 and len(result.scores) == 4_000
    assert all(0 < s < 1 for s in result.scores)
    assert result.efficiency > 2 * result.cvss_efficiency
    assert result.coverage > 0.5
