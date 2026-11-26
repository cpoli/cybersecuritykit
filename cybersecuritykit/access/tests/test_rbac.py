"""Role-based access control with hierarchies and separation of duty, via csk.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

HOSPITAL = access.rbac_policy(
    user_roles=[("ann", "doctor"), ("bob", "nurse")],
    role_permissions=[
        ("nurse", ("chart", "read")),
        ("doctor", ("chart", "write")),
        ("doctor", ("prescription", "write")),
    ],
    hierarchy=[("doctor", "nurse")],  # a doctor inherits what a nurse may do
)


def test_a_senior_role_inherits_its_juniors_permissions():
    assert access.rbac_roles(HOSPITAL, "ann") == {"doctor", "nurse"}
    assert ("chart", "read") in access.rbac_permissions(HOSPITAL, "ann")
    assert access.rbac_check(HOSPITAL, "ann", "chart", "write")
    assert not access.rbac_check(HOSPITAL, "bob", "chart", "write")
    assert not access.rbac_check(HOSPITAL, "nobody", "chart", "read")


def test_a_session_activates_only_some_roles():
    assert not access.rbac_check(HOSPITAL, "ann", "chart", "write", session={"nurse"})
    assert access.rbac_check(HOSPITAL, "ann", "chart", "read", session={"nurse"})
    with pytest.raises(ValueError, match="not authorized"):
        access.rbac_check(HOSPITAL, "bob", "chart", "read", session={"doctor"})


def test_the_policy_flattens_to_lampsons_matrix():
    m = access.rbac_to_matrix(HOSPITAL)
    assert m.rights("ann", "chart") == {"read", "write"}
    assert m.rights("ann", "prescription") == {"write"}
    assert m.rights("bob", "chart") == {"read"} and m.subjects == ("ann", "bob")


def test_roles_shrink_administration_from_users_times_permissions():
    roles = [f"role{r}" for r in range(3)]
    policy = access.rbac_policy(
        user_roles=[(f"user{u:03}", roles[u % 3]) for u in range(100)],
        role_permissions=[(r, (f"{r}_obj{p}", "use")) for r in roles for p in range(10)],
    )
    size = access.rbac_size(policy)
    assert (size.user_roles, size.role_permissions, size.hierarchy) == (100, 30, 0)
    assert size.matrix_entries == 100 * 10


def test_static_separation_of_duty_forbids_conflicting_assignments():
    with pytest.raises(ValueError, match="static"):
        access.rbac_policy(
            user_roles=[("carol", "cashier"), ("carol", "auditor")],
            role_permissions=[],
            ssd=[({"cashier", "auditor"}, 2)],
        )


def test_static_separation_counts_inherited_roles():
    with pytest.raises(ValueError, match="static"):
        access.rbac_policy(
            user_roles=[("carol", "head_cashier"), ("carol", "auditor")],
            role_permissions=[],
            hierarchy=[("head_cashier", "cashier")],
            ssd=[({"cashier", "auditor"}, 2)],
        )


def test_dynamic_separation_of_duty_forbids_activating_both_at_once():
    policy = access.rbac_policy(
        user_roles=[("carol", "cashier"), ("carol", "auditor")],
        role_permissions=[("cashier", ("till", "open")), ("auditor", ("till", "count"))],
        dsd=[({"cashier", "auditor"}, 2)],
    )
    assert access.rbac_check(policy, "carol", "till", "open", session={"cashier"})
    with pytest.raises(ValueError, match="dynamic"):
        access.rbac_check(policy, "carol", "till", "open", session={"cashier", "auditor"})


def test_rbac_inputs_are_validated():
    with pytest.raises(ValueError, match="cycle"):
        access.rbac_policy([], [], hierarchy=[("a", "b"), ("b", "a")])
    with pytest.raises(ValueError):
        access.rbac_policy([], [], ssd=[({"a", "b"}, 1)])
    with pytest.raises(ValueError, match="pair"):
        access.rbac_policy([], [("a", "read")])
    with pytest.raises(ValueError, match="pair"):
        access.rbac_policy([], [("a",)])
