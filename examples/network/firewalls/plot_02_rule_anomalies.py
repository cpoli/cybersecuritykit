r"""
Firewall rule-set anomalies (Al-Shaer and Hamed, 2004)
======================================================

In a first-match list, a rule means what it means only given every rule
above it. Al-Shaer and Hamed compared every pair of rules field by field and
named four ways a pair goes wrong: *shadowing* (a later rule can never fire
because an earlier one with the opposite action catches all its packets),
*redundancy* (the same with the same action), *generalization* (an earlier
exception to a wider later rule) and *correlation* (partial overlap with
opposite actions, so order silently decides).

Build a small rule set with one of each and find them.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# A rule set with every anomaly
# -----------------------------

Rule = network.FirewallRule
rules = [
    Rule("deny", "tcp", src="198.51.100.0/24", name="block-net"),
    Rule("allow", "tcp", src="198.51.100.7/32", name="partner"),
    Rule("allow", "tcp", dport=(80, 80), name="web"),
    Rule("allow", "tcp", dst="192.0.2.80/32", dport=(80, 80), name="web-server"),
    Rule("deny", "tcp", dport=(1, 1023), name="low-ports"),
    Rule("allow", "udp", dport=(53, 53), name="dns"),
    Rule("allow", "udp", name="udp"),
]
found = network.rule_anomalies(rules)
for anomaly in found:
    first, second = rules[anomaly.first].name, rules[anomaly.second].name
    print(f"{anomaly.kind:14} {first} -> {second}")
kinds = {anomaly.kind for anomaly in found}
assert kinds == set(network.ANOMALY_KINDS)

# %%
# The pair matrix
# ---------------

colours = dict(zip(network.ANOMALY_KINDS, range(1, 5), strict=True))
grid = [[0] * len(rules) for _ in rules]
for anomaly in found:
    grid[anomaly.second][anomaly.first] = colours[anomaly.kind]

fig, ax = plt.subplots(figsize=(6, 5))
ax.imshow(grid, cmap="tab10", vmin=0, vmax=9)
names = [rule.name for rule in rules]
ax.set(xticks=range(len(rules)), yticks=range(len(rules)), xlabel="earlier", ylabel="later")
ax.set_xticklabels(names, rotation=45, ha="right")
ax.set_yticklabels(names)
for anomaly in found:
    ax.text(anomaly.first, anomaly.second, anomaly.kind[:3], ha="center", va="center")
ax.set_title(f"{len(found)} anomalous pairs")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Reorder the rules so that no shadowing remains while every packet still
# gets the decision the administrator meant. Check with
# :func:`~cybersecuritykit.network.systems.anomalies.rule_anomalies`.
#
# A worked solution is in :doc:`/exercises/network`.
