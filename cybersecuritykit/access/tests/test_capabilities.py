"""Dennis and Van Horn's capabilities, through the public API of cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access


def test_a_process_reaches_objects_only_through_its_c_list():
    clist = (
        access.capability("editor", {"execute"}),
        access.capability("draft", {"read", "write"}),
    )
    assert access.capability_invoke(clist, 1, "write")
    assert not access.capability_invoke(clist, 0, "write")
    # An index past the end names no capability: there is nothing to forge.
    assert not access.capability_invoke(clist, 2, "read")


def test_attenuation_only_removes_rights():
    cap = access.capability("draft", {"read", "write"})
    weaker = access.capability_attenuate(cap, {"read"})
    assert weaker == access.Capability("draft", frozenset({"read"}))
    with pytest.raises(PermissionError, match="amplify"):
        access.capability_attenuate(weaker, {"read", "write"})


def test_c_lists_are_the_rows_of_the_access_matrix():
    m = access.access_matrix({("p1", "f"): {"read"}, ("p1", "g"): {"write"}, ("p2", "f"): {"x"}})
    lists = access.matrix_to_capabilities(m)
    assert lists["p1"] == (
        access.Capability("f", frozenset({"read"})),
        access.Capability("g", frozenset({"write"})),
    )
    assert lists["p2"] == (access.Capability("f", frozenset({"x"})),)


def test_capability_inputs_are_validated():
    with pytest.raises(ValueError):
        access.capability("", {"read"})
    with pytest.raises(ValueError, match="at least one"):
        access.capability("f", set())
    with pytest.raises(TypeError):
        access.capability_invoke((), True, "read")
    with pytest.raises(ValueError):
        access.capability_invoke((), -1, "read")
