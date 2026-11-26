r"""
Role-based access control (Ferraiolo and Kuhn, 1992)
====================================================

Ferraiolo and Kuhn observed that in most organizations access follows the
job, not the person. Permissions attach to roles, users are assigned
roles, and an administrator maintains two small relations instead of one
large matrix:

.. math::

   \text{allowed}(u, p) \iff \exists r :\ (u, r) \in UA \ \wedge\ (r, p) \in PA.

The RBAC96 family of Sandhu, Coyne, Feinstein and Youman (1996) added role
hierarchies, sessions that activate only some of a user's roles, and
separation-of-duty constraints.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_rbac_scaling

access = csk.access

# %%
# A small hospital
# ----------------
# Doctors are senior to nurses and inherit their permissions. Static
# separation of duty forbids anyone being both a doctor and an auditor.

policy = access.rbac_policy(
    user_roles=[("ann", "doctor"), ("bob", "nurse"), ("cy", "auditor")],
    role_permissions=[
        ("nurse", ("chart", "read")),
        ("doctor", ("chart", "write")),
        ("doctor", ("prescription", "write")),
        ("auditor", ("log", "read")),
    ],
    hierarchy=[("doctor", "nurse")],
    ssd=[(["doctor", "auditor"], 2)],
)
print("ann holds", sorted(access.rbac_roles(policy, "ann")))
assert access.rbac_check(policy, "ann", "chart", "read")
assert not access.rbac_check(policy, "bob", "prescription", "write")

# %%
# Sessions and separation of duty
# -------------------------------
# Ann may log in as a nurse only, and then cannot prescribe. Giving her the
# auditor role as well breaks the static constraint.

assert not access.rbac_check(policy, "ann", "prescription", "write", session=["nurse"])
try:
    access.rbac_policy(
        [("ann", "doctor"), ("ann", "auditor")], [], ssd=[(["doctor", "auditor"], 2)]
    )
except ValueError as error:
    print("refused:", error)
else:
    raise AssertionError("separation of duty was not enforced")

# %%
# Why roles scale
# ---------------
# With 5 roles of 20 permissions each and every user in one role, the
# assignments grow as :math:`U + 100` while the matrix grows as :math:`20U`.

perms = [(f"role{r}", (f"obj{r}_{k}", "use")) for r in range(5) for k in range(20)]
users = [10, 50, 100, 200, 400]
sizes = [
    access.rbac_size(access.rbac_policy([(f"u{i}", f"role{i % 5}") for i in range(n)], perms))
    for n in users
]
for n, size in zip(users, sizes, strict=True):
    print(n, size.user_roles + size.role_permissions, size.matrix_entries)
assert sizes[-1].matrix_entries == 20 * users[-1]
assert sizes[-1].user_roles + sizes[-1].role_permissions == users[-1] + 100

ax = plot_rbac_scaling(users, sizes)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Flatten the hospital policy with :func:`~cybersecuritykit.access.systems.rbac.rbac_to_matrix`.
# How many matrix cells change when a new nurse joins, and how many RBAC
# assignments?
#
# A worked solution is in :doc:`/exercises/access`.
