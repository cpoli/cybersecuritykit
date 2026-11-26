r"""
Capabilities (Dennis and Van Horn, 1966)
========================================

A process in Dennis and Van Horn's supervisor runs inside a *sphere of
protection*: its C-list of capabilities, each naming one object and the rights
it grants. The process names an object only by its index in its own C-list,
so an object that is not in the list cannot be named at all. A capability can
be passed on with fewer rights, never with more:

.. math::

   \operatorname{attenuate}(c, R) = (o_c, R) \quad\text{only if}\quad
   R \subseteq R_c.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# A C-list
# --------
# The editor holds read and write on the draft and read on the style sheet.
# It refers to them as slots 0 and 1.

editor = (
    access.capability("draft", {"read", "write"}),
    access.capability("style", {"read"}),
)
attempts = [(0, "read"), (0, "write"), (1, "read"), (1, "write"), (2, "read")]
granted = [access.capability_invoke(editor, i, right) for i, right in attempts]
for (i, right), ok in zip(attempts, granted, strict=True):
    print(f"slot {i} {right:5}: {ok}")
assert granted == [True, True, True, False, False]

# %%
# Passing on less authority
# -------------------------
# The editor hands a reviewer a read-only copy of the draft. Asking for a
# right the capability does not hold is refused.

review = access.capability_attenuate(editor[0], {"read"})
assert review.obj == "draft" and review.rights == frozenset({"read"})
try:
    access.capability_attenuate(review, {"read", "write"})
except PermissionError as error:
    print("refused:", error)
else:
    raise AssertionError("attenuation amplified a capability")

# %%
# From a protection matrix to C-lists
# -----------------------------------
# A row of an access matrix is a C-list. Converting the matrix gives each
# subject its own list, sorted by object.

matrix = access.access_matrix(
    {("editor", "draft"): {"read", "write"}, ("editor", "style"): {"read"}}
)
clists = access.matrix_to_capabilities(matrix)
assert clists["editor"] == editor

labels = [f"slot {i}: {right}" for i, right in attempts]
ax = plot_decisions(granted, labels, title="the editor's C-list")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Give the reviewer a C-list holding only ``review``. Which of the five
# attempts above succeed for the reviewer, and why does slot 1 fail even
# though the style sheet exists?
#
# A worked solution is in :doc:`/exercises/access`.
