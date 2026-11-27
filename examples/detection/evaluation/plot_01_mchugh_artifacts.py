r"""
McHugh's critique of the DARPA evaluation data (2000)
=====================================================

The 1998 and 1999 DARPA intrusion-detection evaluations at MIT Lincoln
Laboratory gave the field its first shared benchmark: weeks of synthetic
traffic with labelled attacks. John McHugh pointed out that nobody had
checked the synthetic background against real traffic, and later analyses
found artifacts that made the attacks trivially separable, such as attack
packets alone carrying certain TTL values or source addresses. A detector
could score perfectly by learning the generator instead of the attack:

.. math::

    \mathrm{TPR}_{\text{lab}} = 1, \qquad \mathrm{TPR}_{\text{field}} = 0.

Train a one-feature rule on a lab trace whose attacks all come from one
address block, then test it where the attacker does not.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

# %%
# The lab trace
# -------------
# Benign clients sit in 192.0.2.0/24; every attack comes from 198.51.100.0/24.

targets = [network.host_address(2, i) for i in range(20, 60)]
lab = detection.flows(
    network.merge_traffic(
        network.benign_traffic(60.0, 2.0, seed=1),
        network.scan_traffic("198.51.100.7", targets, [22], start=5.0, seed=2),
    )
)
rules = {f: detection.one_feature_rule(lab, lab, f) for f in detection.FLOW_FEATURES}
artifact = rules["orig_block"]
assert artifact.attack_values == frozenset({"198.51.100.0/24"})
assert (artifact.train.tpr, artifact.train.fpr) == (1.0, 0.0)

# %%
# The field
# ---------
# The same kind of scan, from a host inside the client block.

field = detection.flows(
    network.merge_traffic(
        network.benign_traffic(60.0, 2.0, seed=3),
        network.scan_traffic("192.0.2.77", targets, [22], start=5.0, seed=4),
    )
)
moved = {f: detection.one_feature_rule(lab, field, f) for f in detection.FLOW_FEATURES}
assert moved["orig_block"].test.tpr == 0.0
assert moved["state"].test.tpr == 1.0
for f in detection.FLOW_FEATURES:
    print(f"{f:>10}: lab TPR {rules[f].train.tpr:.2f}, field TPR {moved[f].test.tpr:.2f}")

fig, ax = plt.subplots(figsize=(6, 3.5))
xs = range(len(detection.FLOW_FEATURES))
ax.bar(
    [x - 0.2 for x in xs],
    [rules[f].train.tpr for f in detection.FLOW_FEATURES],
    0.4,
    color="#2563eb",
    label="lab",
)
ax.bar(
    [x + 0.2 for x in xs],
    [moved[f].test.tpr for f in detection.FLOW_FEATURES],
    0.4,
    color="#dc2626",
    label="field",
)
ax.set(
    xticks=list(xs),
    xticklabels=detection.FLOW_FEATURES,
    ylabel="detection rate",
    title="One-feature rules, lab against field",
)
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The ``state`` rule survives the move. What false-alarm rate does it have
# in the field, and what benign traffic would make it fail too?
#
# A worked solution is in :doc:`/exercises/detection`.
