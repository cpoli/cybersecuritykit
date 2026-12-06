r"""
Peterson, Birdsall and Fox's ROC curve (1954)
=============================================

A detector that thresholds a score trades misses for false alarms, and no
single operating point describes it. W. Wesley Peterson, Theodore Birdsall
and William Fox, studying radar receivers, plotted the probability of
detection against the probability of false alarm as the threshold sweeps:
the receiver operating characteristic. By the Neyman-Pearson lemma the
likelihood-ratio test gives the highest curve, and for Gaussian noise and
signal-plus-noise separated by :math:`d'` standard deviations it is

.. math::

    \mathrm{TPR} = \Phi\bigl(\Phi^{-1}(\mathrm{FPR}) + d'\bigr), \qquad
    \mathrm{AUC} = \Phi(d' / \sqrt{2}).

Draw the binormal family, then an empirical ROC from simulated anomaly
scores, and pick a Neyman-Pearson threshold for a 1% false-alarm budget.
"""

# %%
import math
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection

# %%
# The binormal family
# -------------------


def phi(x):
    return 0.5 * (1 + math.erf(x / math.sqrt(2)))


curves = [detection.binormal_roc(d, points=201) for d in (0.5, 1.0, 2.0, 3.0)]
for d, curve in zip((0.5, 1.0, 2.0, 3.0), curves, strict=True):
    assert abs(curve.auc - phi(d / math.sqrt(2))) < 1e-3
print("AUC:", [round(c.auc, 3) for c in curves])

# %%
# An empirical curve and a false-alarm budget
# -------------------------------------------
# 2000 benign and 200 attack scores, two standard deviations apart.

rng = random.Random(1)
benign = [rng.gauss(0.0, 1.0) for _ in range(2000)]
attack = [rng.gauss(2.0, 1.0) for _ in range(200)]
scores, labels = benign + attack, [False] * 2000 + [True] * 200
empirical = detection.roc_curve(scores, labels)
assert abs(empirical.auc - phi(2 / math.sqrt(2))) < 0.03
threshold = detection.neyman_pearson_threshold(benign, 0.01)
result = detection.confusion([s >= threshold for s in scores], labels)
assert result.fpr <= 0.01
print(f"threshold {threshold:.2f}: FPR {result.fpr:.4f}, TPR {result.tpr:.3f}")

fig, ax = plt.subplots(figsize=(5, 5))
visualizers.plot_roc(
    [*curves, empirical], labels=["d'=0.5", "d'=1", "d'=2", "d'=3", "simulated"], ax=ax
)
ax.set_title("Receiver operating characteristics")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# How far apart, in standard deviations, must the score distributions be
# for a detector to catch 90% of attacks at a false-alarm rate of 0.1%?
#
# A worked solution is in :doc:`/exercises/detection`.
