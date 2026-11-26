r"""
Fault-tree analysis (Watson, Bell Labs, 1961)
=============================================

H. A. Watson's fault tree, built for the Minuteman launch-control system,
writes an unwanted top event as AND and OR gates over basic failures. Its
minimal cut sets are the smallest groups of failures that cause the top event
on their own, and with independent failures the tree gives the top event's
probability.

Model a toy server outage: both power feeds fail, or the disk fails, or the
disk and the fan fail together.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# Minimal cut sets
# ----------------
# The branch "disk AND fan" is absorbed by "disk" alone, so it is not minimal.

B, Gate = csk.risk.BasicEvent, csk.risk.Gate
outage = Gate(
    "or",
    (
        Gate("and", (B("power_a"), B("power_b"))),
        B("disk"),
        Gate("and", (B("disk"), B("fan"))),
    ),
)
cut_sets = csk.risk.minimal_cut_sets(outage)
print([sorted(c) for c in cut_sets])
assert cut_sets == (frozenset({"disk"}), frozenset({"power_a", "power_b"}))

# %%
# The top-event probability
# -------------------------
# The exact probability is a little below the rare-event bound, the sum of the
# cut-set probabilities.

probabilities = {"power_a": 0.1, "power_b": 0.1, "disk": 0.02, "fan": 0.2}
result = csk.risk.fault_tree_analysis(outage, probabilities)
print(result.probability, result.rare_event_bound)
assert abs(result.probability - (1 - (1 - 0.02) * (1 - 0.1 * 0.1))) < 1e-12
assert abs(result.rare_event_bound - 0.03) < 1e-12

# %%
# Which failure matters most?
# ---------------------------
# Halve each basic event's probability in turn and see how far the top event
# falls. The fan is not in any minimal cut set, so improving it changes nothing.

gains = {}
for name in probabilities:
    better = dict(probabilities, **{name: probabilities[name] / 2})
    gains[name] = result.probability - csk.risk.fault_tree_analysis(outage, better).probability
assert abs(gains["fan"]) < 1e-12
assert max(gains, key=gains.__getitem__) == "disk"

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.bar(list(gains), list(gains.values()), color="#4c72b0")
ax.set_ylabel("fall in outage probability")
ax.set_title("halving one failure probability")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Add a third power feed, so the power branch needs all three feeds to fail.
# How much does the outage probability fall, and which event now dominates?
#
# A worked solution is in :doc:`/exercises/risk`.
