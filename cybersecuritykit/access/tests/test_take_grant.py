"""The take-grant protection model and its sharing theorem, via cybersecuritykit.access."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import cybersecuritykit as csk

access = csk.access


def test_take_copies_a_right_from_the_vertex_taken_from():
    g = access.take_grant_graph({"x", "y"}, {"f"}, [("x", "y", "t"), ("y", "f", "r")])
    result = access.take_grant_share(g, "r", "x", "f", creates=0)
    assert result.shared and result.created == 0
    assert [(s.rule, s.actor, s.via, s.edge) for s in result.derivation] == [
        ("take", "x", "y", ("x", "f", "r"))
    ]


def test_grant_passes_a_right_to_the_vertex_granted_to():
    g = access.take_grant_graph({"x", "y"}, {"f"}, [("x", "y", "g"), ("x", "f", "r")])
    result = access.take_grant_share(g, "r", "y", "f", creates=0)
    assert result.shared
    assert result.derivation[-1].rule == "grant" and result.derivation[-1].edge == ("y", "f", "r")


def test_a_reversed_take_edge_still_shares_once_a_mailbox_is_created():
    # s can take from x, not the other way round; x creates a mailbox, s
    # takes x's grant right over it, grants the right into it, and x takes it.
    g = access.take_grant_graph({"x", "s"}, {"f"}, [("s", "x", "t"), ("s", "f", "r")])
    assert not access.take_grant_share(g, "r", "x", "f", creates=0).shared
    result = access.take_grant_share(g, "r", "x", "f", creates=1)
    assert result.shared and result.created == 1
    assert [s.rule for s in result.derivation] == ["create", "take", "grant", "take"]


def test_an_edge_already_present_needs_no_derivation():
    g = access.take_grant_graph({"x"}, {"f"}, [("x", "f", "r")])
    result = access.take_grant_share(g, "r", "x", "f")
    assert result.shared and result.derivation == () and result.created == 0


def test_objects_cannot_act_so_a_take_through_an_object_chain_stops():
    # An object holding t over another vertex is inert: only subjects apply rules.
    g = access.take_grant_graph({"x"}, {"o", "f"}, [("o", "x", "t"), ("o", "f", "r")])
    result = access.take_grant_share(g, "r", "x", "f")
    assert not result.shared and result.derivation == ()


def test_islands_are_the_tg_connected_groups_of_subjects():
    g = access.take_grant_graph(
        {"a", "b", "c", "d"}, set(), [("a", "b", "t"), ("c", "b", "g"), ("d", "a", "r")]
    )
    assert access.take_grant_islands(g) == (frozenset({"a", "b", "c"}), frozenset({"d"}))


def test_the_sharing_theorem_answers_without_a_search():
    g = access.take_grant_graph({"a", "b", "c"}, set(), [("b", "a", "g"), ("b", "c", "r")])
    assert access.take_grant_can_share(g, "r", "a", "c")
    assert not access.take_grant_can_share(g, "w", "a", "c")
    assert access.take_grant_can_share(g, "r", "b", "c")


@st.composite
def subject_graphs(draw):
    n = draw(st.integers(2, 4))
    names = [f"s{i}" for i in range(n)]
    pairs = [(a, b) for a in names for b in names if a != b]
    edges = draw(
        st.lists(st.tuples(st.sampled_from(pairs), st.sampled_from(["t", "g", "r"])), max_size=6)
    )
    return access.take_grant_graph(set(names), set(), [(a, b, r) for (a, b), r in edges]), names


@settings(max_examples=60, deadline=None)
@given(subject_graphs())
def test_the_search_agrees_with_the_theorem_on_subject_only_graphs(case):
    graph, names = case
    for x in names:
        for y in names:
            if x != y:
                found = access.take_grant_share(graph, "r", x, y, creates=1).shared
                assert found == access.take_grant_can_share(graph, "r", x, y)


def test_take_grant_inputs_are_validated():
    with pytest.raises(ValueError, match="both"):
        access.take_grant_graph({"x"}, {"x"}, [])
    with pytest.raises(ValueError, match="vertex"):
        access.take_grant_graph({"x"}, set(), [("x", "ghost", "t")])
    with pytest.raises(ValueError, match="self"):
        access.take_grant_graph({"x"}, set(), [("x", "x", "t")])
    with pytest.raises(ValueError, match="triples"):
        access.take_grant_graph({"x"}, set(), [("x", "t")])
    g = access.take_grant_graph({"x"}, {"f"}, [])
    with pytest.raises(ValueError, match="subject"):
        access.take_grant_share(g, "r", "f", "x")
    with pytest.raises(ValueError, match="differ"):
        access.take_grant_share(g, "r", "x", "x")
    with pytest.raises(ValueError, match="vertex"):
        access.take_grant_share(g, "r", "x", "ghost")
    with pytest.raises(ValueError, match="objects"):
        access.take_grant_can_share(g, "r", "x", "f")
    with pytest.raises(ValueError):
        access.take_grant_share(g, "r", "x", "f", creates=-1)
