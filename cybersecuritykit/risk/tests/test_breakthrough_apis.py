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
