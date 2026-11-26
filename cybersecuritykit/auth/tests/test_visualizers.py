"""Smoke tests for cybersecuritykit.auth.visualizers."""

from collections import Counter

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import (
    plot_attack_cost,
    plot_crack_curve,
    plot_far_frr,
    plot_guess_probability,
    plot_guessing_metrics,
    plot_guesswork_curve,
    plot_honeyword_detection,
    plot_lamport_work,
    plot_lookup_cost,
    plot_memory_tradeoff,
    plot_phishing,
    plot_rank_frequency,
    plot_score_distributions,
    plot_slow_hash_work,
    plot_totp_drift,
)

auth = csk.auth


def teardown_function():
    plt.close("all")


def _attacks():
    corpus = auth.synthetic_corpus(60, vocabulary_size=40, seed=1)
    file = auth.password_file({f"u{i}": p for i, p in enumerate(corpus)}, salt_bits=8)
    words = auth.synthetic_vocabulary(40)
    return {
        "dictionary": auth.dictionary_attack(file, words, ["identity"]),
        "mangled": auth.dictionary_attack(file, words),
    }


def test_crack_curve_ends_at_each_attacks_cracked_fraction():
    results = _attacks()
    ax = plot_crack_curve(results)
    assert [line.get_ydata()[-1] for line in ax.get_lines()] == [
        r.fraction for r in results.values()
    ]
    assert ax.get_xscale() == "log"


def test_attack_cost_draws_one_bar_per_attack():
    _, ax = plt.subplots()
    results = _attacks()
    assert plot_attack_cost(results, ax=ax) is ax
    assert [p.get_height() for p in ax.patches] == [r.hashes for r in results.values()]


def test_slow_hash_and_memory_tradeoff_plots():
    hashes = [auth.eks_hash("kabo", b"salt", c) for c in range(4)]
    ax = plot_slow_hash_work(hashes)
    assert list(ax.get_lines()[0].get_ydata()) == [h.work for h in hashes]
    result = auth.memory_hard_hash("kabo", b"salt", 64)
    costs = [auth.tradeoff_attack(result, stored_every=k) for k in (1, 2, 4)]
    ax = plot_memory_tradeoff(costs)
    assert list(ax.get_lines()[0].get_ydata()) == [c.penalty for c in costs]


def test_lookup_cost_has_a_point_per_table():
    runs = []
    for t in (2, 4):
        table = auth.rainbow_table(2, chains=60, chain_length=t, alphabet="abcdef")
        digests = [auth.hash_password(p) for p in ("ab", "fc")]
        runs.append((table, [auth.rainbow_lookup(table, d) for d in digests]))
    ax = plot_lookup_cost(runs)
    assert len(ax.get_lines()[0].get_xdata()) == 2


def test_metric_plots():
    corpus = auth.synthetic_corpus(500, seed=2)
    metrics = {"none": auth.guessing_metrics(corpus)}
    ax = plot_guessing_metrics(metrics)
    assert len(ax.patches) == 4
    counts = list(Counter(corpus).values())
    ax = plot_guesswork_curve(counts, [0.25, 0.5])
    assert len(ax.get_lines()[0].get_xdata()) == 2
    assert len(plot_guesswork_curve(counts).get_lines()[0].get_xdata()) == 40
    fit = auth.zipf_fit(counts)
    ax = plot_rank_frequency(counts, fit)
    assert ax.get_xscale() == ax.get_yscale() == "log"


def test_otp_plots():
    ax = plot_lamport_work(5)
    assert list(ax.get_lines()[0].get_ydata()) == [4, 3, 2, 1, 0]
    ax = plot_guess_probability([1, 10, 100])
    assert len(ax.get_lines()) == 3
    key = b"12345678901234567890"
    drift = {
        "fixed": auth.totp_drift(key, drift=2.0, days=30),
        "resync": auth.totp_drift(key, drift=2.0, days=30, resync=True),
    }
    ax = plot_totp_drift(drift)
    assert len(ax.get_lines()) == 4


def test_beyond_password_plots():
    corpus = auth.synthetic_corpus(50, seed=3)
    attacks = [auth.honeyword_attack(corpus, k=k) for k in (2, 5)]
    assert len(plot_honeyword_detection(attacks).get_lines()) == 2
    scores = auth.iris_scores(40, 40, noise=0.3, seed=4)
    ax = plot_score_distributions(scores, threshold=0.4)
    assert ax.get_lines()[0].get_xdata()[0] == 0.4
    assert len(plot_score_distributions(scores).get_lines()) == 0
    rates = auth.far_frr(scores, [0.2, 0.4, 0.6])
    assert len(plot_far_frr(rates, auth.equal_error_rate(scores)).get_lines()) == 3
    assert len(plot_far_frr(rates).get_lines()) == 2
    outcome = auth.phishing_campaign(20, seed=5)
    ax = plot_phishing(outcome)
    assert [p.get_height() for p in ax.patches][2] == 0
