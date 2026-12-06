r"""
Bell-LaPadula confidentiality (Bell and LaPadula, 1973)
=======================================================

Bell and LaPadula gave each subject a clearance and each object a
classification. Both are levels :math:`(r, C)`: a rank and a set of
categories. One level dominates another when

.. math::

   (r_a, C_a) \succeq (r_b, C_b) \iff r_a \ge r_b \;\text{and}\; C_a \supseteq C_b,

and the levels form a lattice. The *simple security property* says no read
up: reading needs :math:`\lambda(s) \succeq \lambda(o)`. The *\*-property*
says no write down: appending needs :math:`\lambda(o) \succeq \lambda(s)`.
Together they let information flow only upwards.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_security_lattice

access = csk.access

# %%
# The lattice
# -----------
# Two ranks (0 unclassified, 1 secret) and two categories give
# :math:`2 \times 2^2 = 8` levels.

levels = access.security_lattice(2, ["NATO", "NUCLEAR"])
assert len(levels) == 8
top, bottom = levels[-1], levels[0]
assert all(access.dominates(top, lv) and access.dominates(lv, bottom) for lv in levels)

nato = access.security_level(1, {"NATO"})
nuclear = access.security_level(1, {"NUCLEAR"})
print("incomparable:", not access.dominates(nato, nuclear), not access.dominates(nuclear, nato))
assert access.level_join(nato, nuclear) == top
assert access.level_meet(nato, nuclear) == access.security_level(1)

# %%
# No read up, no write down
# -------------------------
# A subject cleared for secret NATO may read anything its level dominates
# and append to anything that dominates its level.

readable = [lv for lv in levels if access.blp_allows(nato, lv, "read")]
appendable = [lv for lv in levels if access.blp_allows(nato, lv, "append")]
print(len(readable), "readable,", len(appendable), "appendable")
assert len(readable) == 4 and len(appendable) == 2
assert access.blp_allows(nato, nato, "write")
assert not access.blp_allows(nato, access.security_level(0), "write")

ax = plot_security_lattice(levels, highlight=[nato])
ax.set_title("secret NATO in the lattice")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Which levels may a subject at ``(1, {"NATO"})`` both read and write? Show
# that a Trojan horse running at that level cannot copy a NUCLEAR document
# into a NATO one.
#
# A worked solution is in :doc:`/exercises/access`.
