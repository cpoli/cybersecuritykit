r"""
The Orange Book (US Department of Defense, 1985)
================================================

The Trusted Computer System Evaluation Criteria turned the reference
monitor and Bell-LaPadula into a procurement standard. Its seven classes
run from D (minimal protection) through C1, C2, B1, B2 and B3 to A1
(verified design). Each class adds requirements to the one below, so a
system's rating is the highest class whose requirements, together with all
the lower ones, it meets:

.. math::

   \operatorname{rating}(F) = \max\{\, k : R_{C1} \cup \dots \cup R_k \subseteq F \,\}.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# The ladder
# ----------
# Each class and the features it adds.

for rating, features in access.TCSEC_REQUIREMENTS:
    print(f"{rating}: {', '.join(features)}")

# %%
# Rating three systems
# --------------------
# A time-sharing system with passwords, ACLs and auditing reaches C1 only,
# because it does not clear memory before reusing it. Adding object reuse
# gives C2. Mandatory labels without a C2 base do not count at all.

timeshare = {"identification_authentication", "discretionary_access_control", "audit"}
rated = access.tcsec_rating(timeshare)
print(rated)
assert (rated.rating, rated.missing, rated.next_class) == ("C1", ("object_reuse",), "C2")
assert access.tcsec_rating(timeshare | {"object_reuse"}).rating == "C2"
assert access.tcsec_rating({"labels", "mandatory_access_control"}).rating == "D"

# %%
# Every feature up to a class gives exactly that class.

ladder = []
everything: set[str] = set()
for rating, features in access.TCSEC_REQUIREMENTS:
    everything |= set(features)
    ladder.append(access.tcsec_rating(everything).rating == rating)
assert all(ladder)
assert access.tcsec_rating(everything).next_class is None

names = [rating for rating, _ in access.TCSEC_REQUIREMENTS]
reached = [names.index(r) <= names.index("C2") for r in names]
ax = plot_decisions(reached, names, title="classes reached with object reuse added")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A vendor adds a formal policy model and a trusted path to the C2 system.
# What is its rating, and what does it still need for B2?
#
# A worked solution is in :doc:`/exercises/access`.
