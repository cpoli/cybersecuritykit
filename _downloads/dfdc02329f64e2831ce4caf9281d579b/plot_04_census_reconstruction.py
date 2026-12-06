r"""
Census block reconstruction (Garfinkel, Abowd and Martindale, 2018)
===================================================================

A census publishes only aggregates: per block, the count, median age and mean
age of everyone, of each sex, of each race and of each sex-race pair. Simson
Garfinkel, John Abowd and Christian Martindale showed how those tables act as
equations. Each published statistic constrains the unknown ages
:math:`x_1 \le \dots \le x_c` of a group,

.. math::

   \sum_{j=1}^{c} x_j = c\,\bar x,
   \qquad
   \tfrac12\left(x_{\lceil c/2 \rceil} + x_{\lfloor c/2 \rfloor + 1}\right) = m,

and a solver finds every population consistent with all of them. Re-running
the 2010 tabulations this way, the US Census Bureau recovered the exact
records of 46% of the population, and protected the 2020 census with
differential privacy instead.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

privacy = csk.privacy

# %%
# The published tables
# --------------------
# A fictional block of seven residents, as in the paper. Only the tables are
# published; the residents themselves stay secret.

R = privacy.Resident
block = (
    R(66, "F", "B"),
    R(84, "M", "B"),
    R(30, "M", "A"),
    R(36, "F", "A"),
    R(8, "F", "A"),
    R(18, "M", "B"),
    R(24, "F", "A"),
)
tables = privacy.census_tables(block)
for stat in tables.stats:
    print(stat)

# %%
# Solving the tables
# ------------------
# The search enumerates the ages of each sex-race group that match its count,
# median and mean, then keeps the combinations that reproduce every other
# table. A handful of blocks survive, and the true one is among them.

result = privacy.census_reconstruct(tables, max_age=90)
print(f"{len(result.solutions)} blocks reproduce the tables (truncated: {result.truncated})")
assert tuple(sorted(block)) in result.solutions
assert all(privacy.census_tables(s) == tables for s in result.solutions)
assert not result.truncated

# %%
# Who is exposed
# --------------
# Count, for each true resident, the share of consistent blocks that contain
# them exactly. A resident present in every solution is fully reconstructed:
# here that is every woman and the one Asian man. Only the two Black men
# remain uncertain, and their ages are tied together by their mean and median.

shares = [sum(r in s for s in result.solutions) / len(result.solutions) for r in block]
for r, share in zip(block, shares, strict=True):
    print(f"{r}: in {share:.0%} of solutions")
women = [share for r, share in zip(block, shares, strict=True) if r.sex == "F"]
assert all(share == 1.0 for share in women)
assert sum(share == 1.0 for share in shares) == 5

fig, ax = plt.subplots()
labels = [f"{r.sex}{r.race} {r.age}" for r in block]
colors = ["#dc2626" if share == 1.0 else "#2563eb" for share in shares]
ax.bar(labels, shares, color=colors)
ax.set_ylabel("share of consistent blocks")
ax.set_title(f"{len(result.solutions)} blocks fit the published tables")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Suppose the bureau also published the youngest age in each group. Filter
# ``result.solutions`` by the youngest Black man's age and count how many
# blocks remain. What does that say about adding "harmless" statistics?
#
# A worked solution is in :doc:`/exercises/privacy`.
