"""Smoke tests for cybersecuritykit.privacy.visualizers."""

import dataclasses

import matplotlib.axes
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import (
    plot_class_sizes,
    plot_equivalence_classes,
    plot_exponential_choice,
    plot_homer_statistics,
    plot_laplace_releases,
    plot_membership_scores,
    plot_privacy_loss,
    plot_randomized_response,
    plot_rappor_estimates,
    plot_rdp_curve,
    plot_reconstruction,
    plot_sparse_scores,
    plot_training_loss,
)

privacy = csk.privacy

PEOPLE = privacy.synthetic_population(60, seed=1)


def teardown_function():
    plt.close("all")


def test_randomized_response_draws_one_error_bar_per_design():
    answers = [i % 4 == 0 for i in range(400)]
    results = [privacy.randomized_response(answers, p, seed=1) for p in (0.7, 0.8, 0.9)]
    ax = plot_randomized_response(results)
    assert isinstance(ax, matplotlib.axes.Axes)
    assert list(ax.lines[0].get_xdata()) == [0.7, 0.8, 0.9]
    assert list(ax.lines[-1].get_ydata()) == [0.25, 0.25]


def test_class_sizes_count_people_and_mark_the_unique():
    uniqueness = privacy.uniqueness(PEOPLE)
    _, given = plt.subplots()
    ax = plot_class_sizes(uniqueness, ax=given)
    assert ax is given
    assert sum(bar.get_height() for bar in ax.patches) == len(PEOPLE)
    assert ax.get_title() == f"{uniqueness.fraction:.0%} unique"
    red = [bar for bar in ax.patches if bar.get_facecolor()[0] > 0.8]
    assert red[0].get_height() == uniqueness.unique


def test_equivalence_classes_stack_every_record_and_flag_homogeneity():
    table = privacy.k_anonymize(PEOPLE, 4)
    classes = privacy.equivalence_classes(table)
    ax = plot_equivalence_classes(classes)
    assert sum(bar.get_height() for bar in ax.patches) == len(table.records)
    assert len(ax.get_xticks()) == len(classes)
    one = privacy.EquivalenceClass("130**", "20-29", "F", ("flu", "flu"))
    two = privacy.EquivalenceClass("148**", "20-29", "M", ("flu", "asthma"))
    colors = [bar.get_facecolor()[0] > 0.8 for bar in plot_equivalence_classes([one, two]).patches]
    assert colors == [True, False, False]


def test_reconstruction_plots_errors_bound_and_size():
    results = [privacy.reconstruction_attack((1, 0, 1, 1, 0, 0), e, seed=2) for e in (0, 1, 2)]
    ax = plot_reconstruction(results)
    assert list(ax.lines[0].get_ydata()) == [r.errors for r in results]
    assert list(ax.lines[1].get_ydata()) == [r.bound for r in results]
    assert list(ax.lines[2].get_ydata()) == [6, 6]


def test_laplace_releases_overlay_the_density():
    release = privacy.laplace_mechanism(10.0, 1.0, 0.5, seed=1, samples=500)
    ax = plot_laplace_releases(release)
    assert len(ax.patches) == 40
    assert len(ax.lines[0].get_xdata()) == 201
    assert ax.lines[0].get_label() == "Laplace, $b = 2$"


def test_exponential_choice_pairs_probabilities_and_frequencies():
    choice = privacy.exponential_mechanism(["a", "b", "c"], [0, 1, 3], 1.0, 1.0, samples=200)
    ax = plot_exponential_choice(choice)
    heights = [bar.get_height() for bar in ax.patches]
    assert heights[:3] == list(choice.probabilities)
    assert abs(sum(heights[3:]) - 1) < 1e-10


def test_privacy_loss_draws_each_named_bound():
    loss = privacy.privacy_loss_samples(0.1, 20, seed=1, samples=300)
    ax = plot_privacy_loss(loss, {"basic": 2.0, "advanced": 1.5})
    assert [line.get_label() for line in ax.lines] == ["mean", "basic", "advanced"]
    assert len(plot_privacy_loss(loss).lines) == 1


def test_rdp_curve_marks_the_best_order():
    alphas = [1.5, 2, 4, 8, 16, 32]
    account = privacy.rdp_account([privacy.gaussian_rdp(a, 2.0) for a in alphas], alphas, 10, 1e-5)
    ax = plot_rdp_curve(account)
    assert list(ax.lines[1].get_xdata()) == [account.alpha]
    assert ax.get_xscale() == "log" and ax.get_yscale() == "log"


def test_training_loss_draws_one_curve_per_run():
    data = privacy.synthetic_classification(40, seed=1)
    runs = {
        "SGD": privacy.dp_sgd(data, steps=10, sigma=0.0, seed=1),
        "DP-SGD": privacy.dp_sgd(data, steps=10, seed=1),
    }
    ax = plot_training_loss(runs)
    assert [line.get_label() for line in ax.lines] == ["SGD", "DP-SGD"]
    assert list(ax.lines[1].get_ydata()) == list(runs["DP-SGD"].losses)


def test_rappor_estimates_with_and_without_truth():
    values = ["a.test"] * 30 + ["b.test"] * 10
    reports = privacy.rappor_encode(values, seed=1)
    estimate = privacy.rappor_decode(reports, ["a.test", "b.test"])
    assert len(plot_rappor_estimates(estimate, {"a.test": 30}).patches) == 4
    assert len(plot_rappor_estimates(estimate).patches) == 2


def test_sparse_scores_colour_only_a_declared_match():
    data = privacy.synthetic_ratings(100, 200, seed=1)
    match = privacy.sparse_deanonymize(data, privacy.auxiliary_information(data, 5, 6, seed=1))
    ax = plot_sparse_scores(match)
    assert ax.patches[0].get_facecolor()[0] > 0.8
    assert ax.get_title().endswith("record 5")
    none = plot_sparse_scores(dataclasses.replace(match, match=None))
    assert none.patches[0].get_facecolor()[0] < 0.5 and none.get_title().endswith("no match")


def test_homer_statistics_and_membership_scores_draw_thresholds():
    ax = plot_homer_statistics([4.0, 5.0], [0.1, -0.3], threshold=3.0)
    assert list(ax.lines[0].get_xdata()) == [3.0, 3.0]
    members = privacy.synthetic_records(40, seed=1)
    model = privacy.train_histogram(members)
    attack = privacy.membership_inference(model, members, privacy.synthetic_records(40, seed=2))
    ax = plot_membership_scores(attack)
    assert list(ax.lines[0].get_xdata()) == [attack.threshold, attack.threshold]
    assert ax.get_title() == f"advantage {attack.advantage:.2f}"
