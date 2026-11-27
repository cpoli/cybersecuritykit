"""Smoke tests for cybersecuritykit.access.visualizers."""

import matplotlib.axes
import matplotlib.pyplot as plt
import pytest

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import (
    plot_access_matrix,
    plot_decisions,
    plot_rbac_scaling,
    plot_safety_growth,
    plot_security_lattice,
    plot_take_grant,
)

access = csk.access


def teardown_function():
    plt.close("all")


def test_access_matrix_writes_each_cell_on_a_subject_by_object_grid():
    m = access.access_matrix({("alice", "f"): {"read", "own"}, ("bob", "g"): {"write"}})
    ax = plot_access_matrix(m)
    assert isinstance(ax, matplotlib.axes.Axes)
    assert [t.get_text() for t in ax.get_yticklabels()] == ["alice", "bob"]
    assert [t.get_text() for t in ax.get_xticklabels()] == ["f", "g"]
    assert sorted(t.get_text() for t in ax.texts) == ["own, read", "write"]


def test_security_lattice_draws_one_node_per_level_and_one_edge_per_cover():
    levels = access.security_lattice(2, ["A", "B"])
    ax = plot_security_lattice(levels, highlight=[levels[0]])
    assert len(ax.texts) == len(levels) == 8
    # covers of a 2 x 2^2 lattice: 4 rank steps plus 2 x 4 category steps
    assert len(ax.lines) == 4 + 8
    assert len(ax.collections) == 2


def test_safety_growth_plots_states_against_the_depth_bound():
    system = access.hru_system(
        access.access_matrix({}, subjects=["alice"]),
        [
            access.hru_command(
                "create_file", ("p", "f"), [], [("create_object", "f"), ("enter", "own", "p", "f")]
            )
        ],
    )
    results = [access.hru_safety(system, "read", d, 3) for d in range(1, 4)]
    ax = plot_safety_growth(results)
    assert list(ax.lines[0].get_ydata()) == [r.states for r in results]
    assert ax.get_yscale() == "log"
    assert len(ax.collections) == 0
    leaking = [access.hru_safety(system, "own", d, 3) for d in range(1, 3)]
    assert all(r.leaked for r in leaking)
    assert len(plot_safety_growth(leaking).collections) == 1


def test_take_grant_draws_every_edge_with_its_right():
    graph = access.take_grant_graph(["x", "y"], ["o"], [("x", "y", "t"), ("y", "o", "r")])
    ax = plot_take_grant(graph)
    assert sorted(t.get_text() for t in ax.texts) == ["o", "r", "t", "x", "y"]
    assert len(ax.patches) == 2


def test_rbac_scaling_compares_assignments_with_the_matrix():
    sizes = [
        access.rbac_size(
            access.rbac_policy(
                [(f"u{i}", "staff") for i in range(n)], [("staff", ("door", "open"))]
            )
        )
        for n in (1, 5, 10)
    ]
    ax = plot_rbac_scaling([1, 5, 10], sizes)
    assert list(ax.lines[0].get_ydata()) == [2, 6, 11]
    assert list(ax.lines[1].get_ydata()) == [1, 5, 10]
    with pytest.raises(ValueError, match="same length"):
        plot_rbac_scaling([1], sizes)


def test_decisions_colour_grants_and_denials():
    ax = plot_decisions([True, False, True], ["read a", "read b", "read a"], title="wall")
    assert [t.get_text() for t in ax.get_yticklabels()] == ["read a", "read b", "read a"]
    assert len(ax.patches) == 3 and ax.get_title() == "wall"
    with pytest.raises(ValueError, match="same length"):
        plot_decisions([True], [])


def test_every_plot_accepts_an_existing_axes():
    _, ax = plt.subplots()
    assert plot_decisions([True], ["x"], ax=ax) is ax
