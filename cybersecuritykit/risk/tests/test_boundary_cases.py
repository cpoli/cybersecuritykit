"""Boundary and failure behavior of cybersecuritykit.risk."""

import math

import pytest

import cybersecuritykit as csk

rk = csk.risk
A, B = rk.BasicEvent("A"), rk.BasicEvent("B")


# --- input types --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "build",
    [
        lambda: rk.BasicEvent(""),
        lambda: rk.Gate("xor", (A, B)),
        lambda: rk.Gate("and", ()),
        lambda: rk.Gate("or", (A, "B")),
        lambda: rk.Exploit("", set(), {"root"}),
        lambda: rk.Exploit("noop", {"user"}, set()),
        lambda: rk.TargetPayoffs("t", -1, 1, -1, 5),
        lambda: rk.TargetPayoffs("t", 1, -5, 5, -1),
        lambda: rk.BAGNode("", "or", {"a": 1.0}),
        lambda: rk.BAGNode("x", "xor", {"a": 1.0}),
        lambda: rk.BAGNode("x", "and", {}),
    ],
)
def test_malformed_model_parts_are_rejected(build):
    with pytest.raises(ValueError):
        build()


def test_fault_tree_limits_and_missing_probabilities():
    with pytest.raises(TypeError):
        rk.minimal_cut_sets("A")
    wide = rk.Gate("or", tuple(rk.BasicEvent(f"e{i}") for i in range(21)))
    with pytest.raises(ValueError, match="at most 20"):
        rk.fault_tree_analysis(wide, {f"e{i}": 0.1 for i in range(21)})
    with pytest.raises(ValueError, match="'B'"):
        rk.fault_tree_analysis(rk.Gate("and", (A, B)), {"A": 0.5})


def test_attack_tree_rejects_unknown_impossible_leaves_and_bad_costs():
    tree = rk.Gate("or", (A, B))
    with pytest.raises(ValueError, match="unknown leaves"):
        rk.cheapest_attack(tree, {"A": 1, "B": 1}, impossible={"C"})
    for bad in (-1, True, math.nan):
        with pytest.raises(ValueError, match="non-negative cost"):
            rk.cheapest_attack(tree, {"A": bad, "B": 1})


def test_fips65_rejects_non_threats_and_duplicates():
    threat = rk.Threat("fire", 100.0, 0.5, 0.1)
    with pytest.raises(TypeError):
        rk.annual_loss_expectancy([("fire", 100.0, 0.5, 0.1)])
    with pytest.raises(ValueError, match="twice"):
        rk.annual_loss_expectancy([threat, threat])


def test_vulnerability_window_patch_rate_is_at_most_one():
    with pytest.raises(ValueError, match="patch_rate"):
        rk.vulnerability_window(10, 0, 1, 2, 5, patch_rate=1.5)


def test_attack_graph_rejects_bad_exploits_and_explosions():
    root = rk.Exploit("root", {"user"}, {"root"})
    with pytest.raises(TypeError):
        rk.attack_graph({"user"}, [root, "sudo"], "root")
    with pytest.raises(ValueError, match="distinct"):
        rk.attack_graph({"user"}, [root, root], "root")
    independent = [rk.Exploit(f"x{i}", set(), {f"f{i}"}) for i in range(14)]
    with pytest.raises(ValueError, match="exceeds"):
        rk.attack_graph(set(), independent, "never")


def test_no_critical_set_is_needed_for_an_unreachable_goal():
    root = rk.Exploit("root", {"admin password"}, {"root"})
    assert rk.minimal_critical_sets({"user"}, [root], "root") == ()


def test_gordon_loeb_parameter_limits():
    with pytest.raises(ValueError, match="breach_class"):
        rk.gordon_loeb(0.5, 100, 0.1, breach_class="III")
    with pytest.raises(ValueError, match="v must"):
        rk.gordon_loeb(0.0, 100, 0.1)
    with pytest.raises(ValueError, match="v must"):
        rk.gordon_loeb(1.0, 100, 0.1, breach_class="II")
    for z in (-1, True, math.inf):
        with pytest.raises(ValueError, match="z must"):
            rk.breach_probability(z, 0.5, 0.1)


def test_free_riding_needs_a_known_technology_and_matching_inputs():
    with pytest.raises(ValueError, match="technology"):
        rk.free_riding([1.0], [1.0], "average")
    with pytest.raises(ValueError, match="equal length"):
        rk.free_riding([1.0, 2.0], [1.0], "total effort")
    with pytest.raises(ValueError, match="equal length"):
        rk.free_riding([], [], "total effort")


def test_cvss_vector_parsing_failures():
    full = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    with pytest.raises(TypeError):
        rk.cvss_base_score(b"CVSS:3.1/" + full.encode())
    for vector in (
        "CVSS:2.0/" + full,
        "CVSS:3.1",
        "CVSS:3.1/" + full + "/AV:L",
        "CVSS:3.1/" + full.replace("AV:N", "AV"),
        "CVSS:3.1/" + full.replace("AV:N", "XX:N"),
        "CVSS:3.1/" + full.replace("C:H", "C:Q"),
        "CVSS:3.1/" + full.replace("/A:H", ""),
    ):
        with pytest.raises(ValueError):
            rk.cvss_base_score(vector)


def test_cvss_low_severity_band():
    result = rk.cvss_base_score("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert 0 < result.base_score < 4 and result.severity == "Low"


def test_insurance_parameter_limits():
    for p, rho in ((0.0, 0.1), (1.0, 0.1), (0.5, 1.0)):
        with pytest.raises(ValueError):
            rk.claims_distribution(10, p, rho)
    with pytest.raises(ValueError, match="epsilon"):
        rk.cyber_insurance(10, 0.1, 0.1, 1.0, 1.0, epsilon=1.0)


def test_subnormal_correlation_gives_the_binomial_distribution():
    # (1 - rho) / rho overflows to infinity, so the beta-binomial must fall back.
    assert rk.claims_distribution(1, 0.5, 5e-324) == rk.claims_distribution(1, 0.5, 0.0)


def test_insurance_with_a_vanishing_epsilon_prices_every_claim():
    # Rounded probabilities need not reach 1 - 1e-300, so the premium covers all n claims.
    result = rk.cyber_insurance(2_000, 0.5, 0.0, 1.0, 1.0, epsilon=1e-300)
    assert result.premium <= 1.0


def test_fair_ranges_must_be_ordered_triples_of_finite_numbers():
    good = (1.0, 2.0, 3.0)
    with pytest.raises(ValueError, match="minimum, most likely"):
        rk.fair_simulation((1.0, 2.0), (0.1, 0.2, 0.3), good)
    with pytest.raises(ValueError, match="<="):
        rk.fair_simulation((3.0, 2.0, 1.0), (0.1, 0.2, 0.3), good)
    with pytest.raises(TypeError):
        rk.fair_simulation(good, (0.1, 0.2, 0.3), (1.0, True, 3.0))
    with pytest.raises(ValueError, match="finite"):
        rk.fair_simulation(good, (0.1, 0.2, 0.3), (1.0, 2.0, math.inf))


T1 = rk.TargetPayoffs("T1", 1, -5, -1, 5)
T2 = rk.TargetPayoffs("T2", 2, -2, -1, 2)


def test_stackelberg_rejects_bad_target_lists():
    with pytest.raises(ValueError, match="at least two"):
        rk.stackelberg_security([T1], 1)
    with pytest.raises(ValueError, match="at least two"):
        rk.stackelberg_security([T1, ("T2", 2, -2, -1, 2)], 1)
    with pytest.raises(ValueError, match="distinct"):
        rk.stackelberg_security([T1, T1], 1)


def test_stackelberg_with_a_defender_per_target_covers_everything():
    result = rk.stackelberg_security([T2, T1], 5)
    assert dict(result.coverage) == {"T2": 1.0, "T1": 1.0}
    assert result.attacked == "T2" and result.defender_utility == 2
    assert result.uniform_defender_utility == 2


def test_stackelberg_skips_a_target_the_attacker_never_prefers():
    # Covered, T3 still pays the attacker more than an uncovered T1: T1 is never attacked.
    t3 = rk.TargetPayoffs("T3", 0, -10, 6, 7)
    result = rk.stackelberg_security([T1, t3], 1)
    assert result.attacked == "T3" and result.coverage["T3"] == 1.0
    assert result.coverage["T1"] == 0.0


def test_kill_chain_rejects_unknown_phases():
    with pytest.raises(ValueError, match="unknown"):
        rk.kill_chain({"lateral movement": 0.5})


def test_bayesian_attack_graph_structure_failures():
    shell = rk.BAGNode("shell", "or", {"phish": 0.5})
    with pytest.raises(ValueError, match="root"):
        rk.bayesian_attack_graph([shell], {})
    with pytest.raises(TypeError):
        rk.bayesian_attack_graph(["shell"], {"phish": 0.5})
    with pytest.raises(ValueError, match="twice"):
        rk.bayesian_attack_graph([shell, shell], {"phish": 0.5})
    with pytest.raises(ValueError, match="twice"):
        rk.bayesian_attack_graph([rk.BAGNode("phish", "or", {"vpn": 1.0})], {"phish": 0.5})
    with pytest.raises(ValueError, match=r"\['vpn'\]"):
        rk.bayesian_attack_graph([rk.BAGNode("shell", "or", {"vpn": 1.0})], {"phish": 0.5})
    loop = [rk.BAGNode("x", "or", {"y": 1.0}), rk.BAGNode("y", "or", {"x": 1.0})]
    with pytest.raises(ValueError, match="cycle"):
        rk.bayesian_attack_graph(loop, {"phish": 0.5})
    with pytest.raises(ValueError, match="at most 20"):
        rk.bayesian_attack_graph([], {f"r{i}": 0.5 for i in range(21)})


def test_bayesian_attack_graph_evidence_failures():
    shell = rk.BAGNode("shell", "and", {"phish": 1.0})
    with pytest.raises(ValueError, match="unknown states"):
        rk.bayesian_attack_graph([shell], {"phish": 0.5}, {"root": True})
    with pytest.raises(ValueError, match="probability zero"):
        rk.bayesian_attack_graph([shell], {"phish": 0.5}, {"phish": False, "shell": True})


def test_breach_fit_needs_data_and_spread():
    with pytest.raises(ValueError, match="distribution"):
        rk.synthetic_breach_sizes(5, "exponential")
    with pytest.raises(ValueError, match="two distinct"):
        rk.breach_size_fit([])
    with pytest.raises(ValueError, match="two distinct"):
        rk.breach_size_fit([5.0, 5.0, 5.0])
    with pytest.raises(ValueError, match="two distinct"):
        rk.breach_size_fit([1.0, 2.0, 3.0], xmin=3.0)


def test_epss_input_failures():
    with pytest.raises(ValueError, match="equal length"):
        rk.coverage_efficiency([True], [True, False])
    assert rk.coverage_efficiency([False], [False]) == (0.0, 0.0)
    with pytest.raises(ValueError, match="non-empty"):
        rk.epss([])
