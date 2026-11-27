"""k-anonymity (2002), l-diversity (2006) and t-closeness (2007)."""

import itertools
import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

privacy = csk.privacy


def person(name, zip_code, sex, age, condition):
    return privacy.Person(name, zip_code, sex, f"{1999 - age}-06-15", age, condition)


TOY = (
    person("P1", "13053", "F", 28, "flu"),
    person("P2", "13068", "F", 29, "flu"),
    person("P3", "13068", "M", 21, "flu"),
    person("P4", "13053", "M", 23, "flu"),
    person("P5", "14853", "F", 50, "asthma"),
    person("P6", "14853", "M", 55, "diabetes"),
    person("P7", "14850", "M", 47, "heart disease"),
    person("P8", "14850", "F", 49, "flu"),
)
ORDER = ("asthma", "diabetes", "flu", "heart disease")
LEVELS = [(z, a, s) for z in range(6) for a in range(5) for s in range(2)]


def test_generalization_hierarchies():
    table = privacy.generalize(TOY, (3, 2, 1))
    assert table.levels == (3, 2, 1)
    assert table.suppressed == 0
    assert table.records[0] == privacy.GeneralizedRecord("13***", "20-29", "*", "flu")
    assert table.records[6] == privacy.GeneralizedRecord("14***", "40-49", "*", "heart disease")
    ages = [privacy.generalize(TOY[:1], (0, a, 0)).records[0].age for a in range(5)]
    assert ages == ["28", "25-29", "20-29", "20-39", "*"]
    assert privacy.generalize(TOY[:1], (5, 0, 0)).records[0].zip_code == "*****"
    assert privacy.generalize(TOY[:1], (0, 0, 0)).records[0].sex == "F"


def test_equivalence_classes_and_k():
    table = privacy.generalize(TOY, (3, 2, 1))
    classes = privacy.equivalence_classes(table)
    assert [(c.zip_code, c.age, len(c.conditions)) for c in classes] == [
        ("13***", "20-29", 4),
        ("14***", "40-49", 2),
        ("14***", "50-59", 2),
    ]
    assert privacy.k_anonymity(table) == 2
    assert privacy.k_anonymity(privacy.generalize(TOY, (3, 3, 1))) == 4
    assert privacy.k_anonymity(privacy.generalize(TOY, (0, 0, 0))) == 1


def test_homogeneity_attack_discloses_a_uniform_class():
    # Machanavajjhala et al. (2006): k-anonymity says nothing about the sensitive values.
    table = privacy.generalize(TOY, (3, 2, 1))
    attack = privacy.homogeneity_attack(table, TOY[0])
    assert (attack.candidates, attack.conditions) == (4, ("flu",))
    assert attack.disclosed == "flu" and attack.confidence == 1.0
    mixed = privacy.homogeneity_attack(table, TOY[4])
    assert mixed.disclosed is None and mixed.confidence == 0.5
    background = privacy.homogeneity_attack(table, TOY[4], exclude=("diabetes",))
    assert background.disclosed == "asthma"


def test_suppressed_outlier_is_not_found():
    # An 82-year-old alone in 14867 would force full age generalization; Samarati
    # suppresses that one record instead.
    outlier = person("Q", "14867", "M", 82, "migraine")
    table = privacy.k_anonymize((*TOY, outlier), 3, max_suppressed=1)
    assert table.suppressed == 1 and len(table.records) == 8
    assert "migraine" not in {r.condition for r in table.records}
    attack = privacy.homogeneity_attack(table, outlier)
    assert (attack.candidates, attack.conditions) == (0, ())
    assert attack.disclosed is None and attack.confidence == 0.0


def test_l_diversity_distinct_and_entropy():
    table = privacy.generalize(TOY, (3, 2, 1))
    assert privacy.l_diversity(table) == 1
    assert privacy.l_diversity(privacy.generalize(TOY, (4, 4, 1))) == 4
    top = privacy.generalize(TOY, (5, 4, 1))
    h = 5 / 8 * math.log(8 / 5) + 3 / 8 * math.log(8)
    assert abs(privacy.entropy_l_diversity(top) - math.exp(h)) < 1e-12
    assert privacy.entropy_l_diversity(table) == 1.0


def test_t_closeness_equal_and_ordered_distance():
    # Li, Li and Venkatasubramanian (2007): earth mover's distance to the table's distribution.
    table = privacy.generalize(TOY, (3, 2, 1))
    assert abs(privacy.t_closeness(table) - 0.75) < 1e-12
    assert abs(privacy.t_closeness(table, ORDER) - 5 / 12) < 1e-12
    assert privacy.t_closeness(privacy.generalize(TOY, (5, 4, 1))) == 0.0


def test_samarati_search_finds_a_minimal_generalization():
    for k in (2, 3, 4):
        table = privacy.k_anonymize(TOY, k)
        assert privacy.k_anonymity(table) >= k
        height = sum(table.levels)
        for levels in LEVELS:
            if sum(levels) < height:
                assert privacy.k_anonymity(privacy.generalize(TOY, levels)) < k


def test_l_and_t_constraints_are_honored():
    diverse = privacy.k_anonymize(TOY, 2, l=2)
    assert privacy.l_diversity(diverse) >= 2
    close = privacy.k_anonymize(TOY, 2, t=0.5, order=ORDER)
    assert privacy.t_closeness(close, ORDER) <= 0.5
    loose = privacy.k_anonymize(TOY, 2, t=0.5)
    assert privacy.t_closeness(loose) <= 0.5


@settings(max_examples=15, deadline=None)
@given(st.integers(2, 6), st.integers(0, 10), st.integers(0, 500))
def test_suppression_budget_is_respected(k, budget, seed):
    people = privacy.synthetic_population(60, seed=seed)
    table = privacy.k_anonymize(people, k, max_suppressed=budget)
    assert table.suppressed <= budget
    assert len(table.records) + table.suppressed == 60
    assert privacy.k_anonymity(table) >= k
    for a, b in itertools.pairwise(privacy.equivalence_classes(table)):
        assert (a.zip_code, a.age, a.sex) < (b.zip_code, b.age, b.sex)


def test_impossible_requests_raise():
    with pytest.raises(ValueError, match="no generalization"):
        privacy.k_anonymize(TOY, 9)
    with pytest.raises(ValueError, match="no generalization"):
        privacy.k_anonymize(TOY, 2, l=5)
    with pytest.raises(ValueError, match="no generalization"):
        privacy.k_anonymize(TOY, 9, max_suppressed=8)


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.generalize(TOY, (6, 0, 0)), ValueError),
        (lambda: privacy.generalize(TOY, (0, 5, 0)), ValueError),
        (lambda: privacy.generalize(TOY, (0, 0, 2)), ValueError),
        (lambda: privacy.generalize(TOY, (0, 0)), ValueError),
        (lambda: privacy.generalize(TOY, (0, 0, True)), TypeError),
        (lambda: privacy.k_anonymize(TOY, 0), ValueError),
        (lambda: privacy.k_anonymize(TOY, 2, l=0), ValueError),
        (lambda: privacy.k_anonymize(TOY, 2, t=1.5), ValueError),
        (lambda: privacy.k_anonymize(TOY, 2, max_suppressed=-1), ValueError),
        (lambda: privacy.k_anonymize((), 2), ValueError),
        (lambda: privacy.k_anonymity(privacy.generalize(TOY[:0], (0, 0, 0))), ValueError),
        (lambda: privacy.t_closeness(privacy.generalize(TOY, (0, 0, 0)), ("flu",)), ValueError),
        (
            lambda: privacy.t_closeness(privacy.generalize(TOY, (0, 0, 0)), ("flu", "flu")),
            ValueError,
        ),
    ],
)
def test_anonymity_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
