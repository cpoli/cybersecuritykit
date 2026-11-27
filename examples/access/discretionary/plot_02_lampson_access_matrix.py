r"""
The access matrix (Lampson, 1971)
=================================

Lampson described the protection state of any system as one matrix
:math:`A`, with a row per subject and a column per object. Each entry lists
what the subject may do to the object:

.. math::

   \text{allowed}(s, o, r) \iff r \in A[s, o].

Reading a column gives the object's access control list. Reading a row gives
the subject's capability list. The owner of an object may change any entry
in its column, and the holder of a copy flag ``r*`` may pass ``r`` on.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_access_matrix

access = csk.access

# %%
# A small office
# --------------
# Alice owns the report, Bob may read it and may pass that right on, and Bob
# owns the budget.

matrix = access.access_matrix(
    {
        ("alice", "report"): {"own", "read", "write"},
        ("bob", "report"): {"read", "read*"},
        ("bob", "budget"): {"own", "read"},
    },
    subjects=["carol"],
)
print(matrix.subjects, matrix.objects)
assert access.matrix_allows(matrix, "alice", "report", "write")
assert not access.matrix_allows(matrix, "carol", "report", "read")

# %%
# Columns and rows
# ----------------
# The same rights, stored by object (an ACL) or by subject (a C-list).

print("ACL of report:", dict(access.acl(matrix, "report")))
print("C-list of bob:", dict(access.capability_list(matrix, "bob")))
assert sorted(access.acl(matrix, "report")) == ["alice", "bob"]
assert sorted(access.capability_list(matrix, "bob")) == ["budget", "report"]

# %%
# Changing the matrix
# -------------------
# Bob holds the copy flag, so he may give Carol read on the report. Carol has
# no copy flag, so she cannot pass it on. Alice owns the report, so she may
# revoke what Bob gave.

shared = access.matrix_grant(matrix, "bob", "carol", "report", "read")
assert access.matrix_allows(shared, "carol", "report", "read")
try:
    access.matrix_grant(shared, "carol", "dave", "report", "read")
except PermissionError as error:
    print("refused:", error)
else:
    raise AssertionError("a right was passed on without ownership or a copy flag")
revoked = access.matrix_revoke(shared, "alice", "carol", "report", "read")
assert not access.matrix_allows(revoked, "carol", "report", "read")

ax = plot_access_matrix(shared)
ax.set_title("after Bob shares the report with Carol")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Alice wants Carol to be able to share the report too. Which right must she
# enter in Carol's cell? After Carol shares it with Dave, Alice revokes
# Carol's rights: does Dave keep his?
#
# A worked solution is in :doc:`/exercises/access`.
