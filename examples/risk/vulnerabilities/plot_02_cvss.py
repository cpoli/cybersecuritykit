r"""
The Common Vulnerability Scoring System (CVSS, 2005)
====================================================

CVSS, designed for the US National Infrastructure Advisory Council and handed
to FIRST in 2005, gave vendors and defenders one open formula for a
vulnerability's severity. Its base score combines exploitability (how the
attacker gets in) with impact (what breaks), on a 0-10 scale. This example
uses the version 3.1 equations.

Score a few vectors, then see which metric moves the score most.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# Published scores
# ----------------
# A network-reachable, unauthenticated bug that breaks everything across a
# scope change scores the maximum; the second vector is the specification's
# example for a local, user-assisted bug.

worst = csk.risk.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
print(worst.base_score, worst.severity)
assert worst.base_score == 10.0 and worst.severity == "Critical"

local = csk.risk.cvss_base_score("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")
print(local.base_score, local.severity)
assert local.base_score == 7.8 and local.severity == "High"

# %%
# One metric at a time
# --------------------
# Start from a critical unscoped bug and change one metric to its least severe
# value. Requiring physical access cuts the score the most.

base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
changes = {"AV:P": "AV:N", "AC:H": "AC:L", "PR:H": "PR:N", "UI:R": "UI:N", "C:N": "C:H"}
scores = {
    new: csk.risk.cvss_base_score(base.replace(old, new)).base_score for new, old in changes.items()
}
print(scores)
assert csk.risk.cvss_base_score(base).base_score == 9.8
assert min(scores, key=scores.__getitem__) == "AV:P"

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.bar(list(scores), list(scores.values()), color="#4c72b0")
ax.axhline(9.8, color="#c44e52", linestyle="--", label="unchanged: 9.8")
ax.set_ylim(0, 10)
ax.set_ylabel("base score")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Find a vector whose base score is exactly in the "Medium" band (4.0-6.9)
# with network access and high confidentiality impact. Which other metrics
# must you lower to get there?
#
# A worked solution is in :doc:`/exercises/risk`.
