r"""
Wang, Zhang and Shin's SYN-FIN CUSUM flood detector (2002)
==========================================================

In normal TCP each connection that opens with a SYN ends with a FIN or a
RST, so the two counts track each other. A SYN flood breaks that balance.
Haining Wang, Danlu Zhang and Kang Shin normalized the per-interval
difference by a running average of the FIN count, so the detector needs no
knowledge of the site's traffic volume, and ran Page's cumulative sum on it:

.. math::

    X_n = \frac{\mathrm{SYN}_n - \mathrm{FIN}_n}{\bar F_n}, \qquad
    y_n = \max(0,\; y_{n-1} + X_n - a),

raising an alarm when :math:`y_n` exceeds a threshold :math:`N`. The drift
:math:`a` absorbs the normal imbalance, so :math:`y_n` stays near zero until
a change and then grows linearly.

Watch the statistic on simulated traffic before and during a toy flood.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection
network = csk.network

# %%
# A quiet minute
# --------------

normal = network.benign_traffic(60.0, 10.0, seed=1)
quiet = detection.syn_fin_cusum(normal)
assert not quiet.detected and max(quiet.statistic) < quiet.threshold
print(f"normal traffic: max y = {max(quiet.statistic):.2f}")

# %%
# A flood at t = 30 s
# -------------------
# Fifty spoofed SYNs a second against one victim, for ten seconds.

flood = network.syn_flood_traffic("203.0.113.10", start=30.0, duration=10.0, rate=50.0, seed=2)
result = detection.syn_fin_cusum(network.merge_traffic(normal, flood))
assert result.detected and 30.0 < result.alarm_time <= 32.0
print(f"alarm at t = {result.alarm_time:.0f} s")

fig, ax = plt.subplots(figsize=(6.5, 3.5))
visualizers.plot_cusum(result, ax=ax)
ax.set_title("SYN-FIN CUSUM during a toy SYN flood")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Lower the flood rate step by step. What is the weakest flood the default
# drift and threshold still detect within ten seconds, and what does
# raising the drift do to it?
#
# A worked solution is in :doc:`/exercises/detection`.
