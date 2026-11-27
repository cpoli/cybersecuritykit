r"""
Liu, Ting and Zhou's isolation forest (2008)
============================================

Most anomaly detectors model the normal data and measure distance from it.
Fei Tony Liu, Kai Ming Ting and Zhi-Hua Zhou isolated anomalies directly:
split the data on a random feature at a random value, again and again, and
anomalies, being few and different, end up alone after few splits. Averaged
over many random trees built on small subsamples, the path length
:math:`h(x)` gives the score

.. math::

    s(x, n) = 2^{-E[h(x)] / c(n)}, \qquad
    c(n) = 2H(n - 1) - 2(n - 1)/n,

where :math:`c(n)` is the average path length of an unsuccessful search in
a binary search tree. Scores near 1 are anomalies; scores well below 0.5
are normal.

Score toy flow features, bytes sent and connection duration, for normal
clients and a few exfiltrating hosts.
"""

# %%
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection

# %%
# Synthetic flow features
# -----------------------
# Normal flows send a few kilobytes in a second or two; ten exfiltration
# flows send far more for longer.

rng = random.Random(1)
normal = [(rng.gauss(4.0, 1.0), rng.gauss(1.5, 0.4)) for _ in range(500)]
exfil = [(rng.gauss(40.0, 5.0), rng.gauss(12.0, 2.0)) for _ in range(10)]
forest = detection.isolation_forest(normal + exfil, trees=100, sample_size=256, seed=1)
assert forest.height_limit == 8 and len(forest.trees) == 100
assert round(detection.average_path_length(256), 3) == 10.245

# %%
# Scores
# ------

scores = detection.isolation_scores(forest, normal + exfil)
labels = [False] * len(normal) + [True] * len(exfil)
lowest_attack = min(s for s, bad in zip(scores, labels, strict=True) if bad)
highest_normal = max(s for s, bad in zip(scores, labels, strict=True) if not bad)
assert lowest_attack > 0.6 and sum(s > lowest_attack for s in scores[: len(normal)]) <= 5
print(f"lowest exfiltration score {lowest_attack:.3f}, highest normal {highest_normal:.3f}")
roc = detection.roc_curve(scores, labels)
assert roc.auc > 0.99

fig, ax = plt.subplots(figsize=(6, 3.5))
visualizers.plot_scores(scores, labels, threshold=0.6, bins=25, ax=ax)
ax.set(xlabel="anomaly score s(x, 256)", title="Isolation forest on toy flow features")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Shrink ``sample_size`` to 16 and grow the exfiltration group to 100 flows.
# Which setting isolates a dense cluster of anomalies better, and why does
# subsampling help against masking?
#
# A worked solution is in :doc:`/exercises/detection`.
