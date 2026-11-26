"""Lampson's access matrix, through the public API of cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

# Lampson's running example: two users, a shared file and a private one.
CELLS = {
    ("alice", "report"): {"own", "read", "write"},
    ("bob", "report"): {"read"},
    ("bob", "notes"): {"own", "read*"},
}


def test_the_matrix_collects_rows_and_columns_from_its_cells():
    m = access.access_matrix(CELLS, objects=["spare"])
    assert m.subjects == ("alice", "bob")
    assert m.objects == ("notes", "report", "spare")
    assert m.rights("bob", "report") == frozenset({"read"})
    assert m.rights("alice", "notes") == frozenset()


def test_empty_cells_are_dropped_and_cells_are_read_only():
    m = access.access_matrix({("alice", "report"): set()}, subjects=["alice"])
    assert dict(m.cells) == {}
    assert m.objects == ("report",)
    with pytest.raises(TypeError):
        m.cells[("alice", "report")] = frozenset({"read"})  # type: ignore[index]


def test_columns_are_acls_and_rows_are_capability_lists():
    m = access.access_matrix(CELLS)
    assert access.acl(m, "report") == {
        "alice": frozenset({"own", "read", "write"}),
        "bob": frozenset({"read"}),
    }
    assert access.capability_list(m, "bob") == {
        "notes": frozenset({"own", "read*"}),
        "report": frozenset({"read"}),
    }
    assert access.matrix_allows(m, "bob", "report", "read")
    assert not access.matrix_allows(m, "bob", "report", "write")


def test_an_owner_grants_and_revokes_any_right():
    m = access.access_matrix(CELLS)
    granted = access.matrix_grant(m, "alice", "carol", "report", "write")
    assert granted.subjects == ("alice", "bob", "carol")
    assert access.matrix_allows(granted, "carol", "report", "write")
    revoked = access.matrix_revoke(granted, "alice", "carol", "report", "write")
    assert not access.matrix_allows(revoked, "carol", "report", "write")
    assert m.rights("carol", "report") == frozenset()  # the original is unchanged
    both = access.matrix_grant(granted, "alice", "carol", "report", "read")
    partly = access.matrix_revoke(both, "alice", "carol", "report", "write")
    assert partly.rights("carol", "report") == {"read"}


def test_the_copy_flag_lets_a_holder_pass_on_the_plain_right():
    m = access.access_matrix(CELLS)
    passed = access.matrix_grant(m, "bob", "carol", "notes", "read")
    assert passed.rights("carol", "notes") == frozenset({"read"})
    with pytest.raises(PermissionError, match="copy flag"):
        access.matrix_grant(passed, "carol", "dave", "notes", "read")


def test_only_an_owner_revokes():
    m = access.access_matrix(CELLS)
    with pytest.raises(PermissionError, match="own"):
        access.matrix_revoke(m, "bob", "alice", "report", "write")


@pytest.mark.parametrize(
    ("cells", "error"),
    [
        ({("alice",): {"read"}}, TypeError),
        ({("alice", ""): {"read"}}, ValueError),
        ({("alice", "f"): "read"}, TypeError),
        ({("alice", "f"): {1}}, TypeError),
    ],
)
def test_malformed_cells_are_rejected(cells, error):
    with pytest.raises(error):
        access.access_matrix(cells)
