r"""
Biba integrity (Biba, 1977)
===========================

Biba showed that integrity is the dual of confidentiality. A
high-integrity subject must not be corrupted by low-integrity data. Biba's
*strict integrity* policy mirrors Bell-LaPadula: no read down, no write up.

.. math::

   \text{read}(s, o) \iff \omega(o) \succeq \omega(s), \qquad
   \text{write}(s, o) \iff \omega(s) \succeq \omega(o).

The *low-water-mark* policy is more permissive about reading. A subject may
read anything, but its level drops to the meet of its level and the
object's, so it can no longer write where it used to.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# Strict integrity
# ----------------
# Three integrity ranks: 2 for the system binaries, 1 for vetted user data
# and 0 for downloads from the network.

system, vetted, download = (access.security_level(r) for r in (2, 1, 0))
installer = vetted
checks = [
    ("read system", access.biba_allows(installer, system, "read")),
    ("read download", access.biba_allows(installer, download, "read")),
    ("write system", access.biba_allows(installer, system, "write")),
    ("write download", access.biba_allows(installer, download, "write")),
]
for name, ok in checks:
    print(f"{name:15} {ok}")
assert [ok for _, ok in checks] == [True, False, False, True]

# %%
# The mirror of Bell-LaPadula
# ---------------------------
# Between different levels, Biba allows a read exactly when Bell-LaPadula
# forbids it, and a write exactly when Bell-LaPadula forbids an append (its
# blind write up).

levels = [system, vetted, download]
for s in levels:
    for o in levels:
        if s != o:
            for mode, dual in (("read", "read"), ("write", "append")):
                assert access.biba_allows(s, o, mode) != access.blp_allows(s, o, dual)

# %%
# The low water mark
# ------------------
# Under the low-water-mark policy an administrator at rank 2 reads vetted
# data, then a download, then a system file. Its level drops to 1, then to
# 0, and reading a higher object does not raise it again. It may no longer
# write the system binaries.

trail = access.biba_low_water_mark(system, [vetted, download, system])
print([level.rank for level in trail])
assert [level.rank for level in trail] == [2, 1, 0, 0]
assert not access.biba_allows(trail[-1], system, "write")

ax = plot_decisions([ok for _, ok in checks], [name for name, _ in checks], title="Biba strict")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Give the installer the category ``{"signed"}`` but leave the system
# binaries without it. Which of the four checks change? Explain in terms of
# dominance.
#
# A worked solution is in :doc:`/exercises/access`.
