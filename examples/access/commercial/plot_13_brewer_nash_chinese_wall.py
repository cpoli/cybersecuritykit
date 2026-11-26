r"""
The Chinese wall (Brewer and Nash, 1989)
========================================

A consultant may advise any company, but after seeing one bank's data must
not see a competing bank's. Brewer and Nash formalized this rule from the
City of London. Objects belong to company datasets, and companies to
conflict-of-interest classes. A subject with access history :math:`H_s`
may read an object if it has already accessed that company, or no company
in the same class:

.. math::

   \text{read}(s, o) \iff \operatorname{co}(o) \in H_s \ \vee
   \ \forall c \in H_s : \operatorname{class}(c) \ne \operatorname{class}(\operatorname{co}(o)).

It may write only if it has read no other company's unsanitized data,
which it could otherwise copy across the wall. Unlike Bell-LaPadula, the
permissions depend on history.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

datasets = {
    "bank_a.xls": "BankA",
    "bank_b.xls": "BankB",
    "oil_x.doc": "OilX",
    "oil_y.doc": "OilY",
}
classes = {"BankA": "banks", "BankB": "banks", "OilX": "oil", "OilY": "oil"}

# %%
# The read rule
# -------------
# Ann reads Bank A, then Oil X from another class. Bank B and Oil Y are now
# on the other side of the wall. Bob starts fresh and may read Bank B.

requests = [
    ("ann", "bank_a.xls", "read"),
    ("ann", "oil_x.doc", "read"),
    ("ann", "bank_b.xls", "read"),
    ("ann", "oil_y.doc", "read"),
    ("bob", "bank_b.xls", "read"),
]
wall = access.chinese_wall(requests, datasets, classes)
for (s, o, m), ok in zip(requests, wall.decisions, strict=True):
    print(f"{s} {m:5} {o:11} {ok}")
assert wall.decisions == (True, True, False, False, True)
assert wall.accessed["ann"] == ("BankA", "OilX")

# %%
# The write rule
# --------------
# Ann has read Bank A and Oil X. If she could write to Oil X, Bank A's data
# could flow there and on to whoever reads Oil X later. Carol has read only
# Oil Y and a sanitized market report, so she may write Oil Y.

writes = [
    ("ann", "bank_a.xls", "read"),
    ("ann", "oil_x.doc", "read"),
    ("ann", "oil_x.doc", "write"),
    ("carol", "oil_y.doc", "read"),
    ("carol", "market.pdf", "read"),
    ("carol", "oil_y.doc", "write"),
]
wall = access.chinese_wall(writes, datasets, classes, sanitized=["market.pdf"])
assert wall.decisions == (True, True, False, True, True, True)

ax = plot_decisions(
    list(wall.decisions), [f"{s} {m} {o}" for s, o, m in writes], title="Chinese wall"
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Show that no single consultant can ever read both banks, whatever order
# the requests come in. What is the largest number of companies one
# consultant can read here?
#
# A worked solution is in :doc:`/exercises/access`.
