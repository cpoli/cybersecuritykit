"""Zanzibar relation tuples and userset rewrites, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

CONFIG = {
    "doc": {
        "owner": [("this",)],
        "editor": [("this",), ("computed_userset", "owner")],
        "viewer": [
            ("this",),
            ("computed_userset", "editor"),
            ("tuple_to_userset", "parent", "viewer"),
        ],
    },
    "folder": {"viewer": [("this",)]},
}
TUPLES = [
    access.relation_tuple(t)
    for t in (
        "doc:readme#owner@alice",
        "doc:readme#viewer@group:eng#member",
        "group:eng#member@bob",
        "doc:readme#parent@folder:root",
        "folder:root#viewer@carol",
    )
]


def check(user, relation="viewer", obj="doc:readme", tuples=TUPLES):
    return access.zanzibar_check(tuples, CONFIG, obj, relation, user)


def test_a_relation_tuple_is_parsed_from_paper_notation():
    t = access.relation_tuple("doc:readme#viewer@group:eng#member")
    assert (t.obj, t.relation, t.user) == ("doc:readme", "viewer", "group:eng#member")


def test_the_owner_is_an_editor_and_a_viewer_through_computed_usersets():
    assert check("alice", "owner").allowed
    assert check("alice", "editor").allowed
    result = check("alice")
    assert result.allowed and result.path == (TUPLES[0],)


def test_group_membership_is_a_userset_in_a_tuple():
    result = check("bob")
    assert result.allowed and result.path == (TUPLES[1], TUPLES[2])
    assert not check("bob", "editor").allowed


def test_a_folder_viewer_sees_the_document_through_tuple_to_userset():
    result = check("carol")
    assert result.allowed and result.path == (TUPLES[3], TUPLES[4])


def test_a_stranger_is_denied_after_reading_every_relevant_tuple():
    result = check("dave")
    assert not result.allowed and result.path == ()
    assert result.lookups > check("alice").lookups


def test_cyclic_group_nesting_terminates():
    loop = [
        access.relation_tuple("group:a#member@group:b#member"),
        access.relation_tuple("group:b#member@group:a#member"),
        access.relation_tuple("group:b#member@erin"),
    ]
    assert access.zanzibar_check(loop, {}, "group:a", "member", "erin").allowed
    assert not access.zanzibar_check(loop, {}, "group:a", "member", "dave").allowed


def test_zanzibar_inputs_are_validated():
    for bad in ("doc:readme#viewer", "readme#viewer@alice", "doc:readme@alice"):
        with pytest.raises(ValueError):
            access.relation_tuple(bad)
    with pytest.raises(ValueError, match="rewrite"):
        access.zanzibar_check(
            TUPLES, {"doc": {"viewer": [("magic",)]}}, "doc:readme", "viewer", "x"
        )
    with pytest.raises(ValueError):
        check("alice", obj="readme")
    with pytest.raises(TypeError):
        access.zanzibar_check(["doc:readme#owner@alice"], CONFIG, "doc:readme", "owner", "alice")
