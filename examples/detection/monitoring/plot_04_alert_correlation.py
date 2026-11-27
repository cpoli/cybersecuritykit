r"""
Valdes and Skinner's probabilistic alert correlation (2001)
===========================================================

Several sensors watching the same network report the same attack many
times, and an analyst drowns in alerts. Alfonso Valdes and Keith Skinner
fused alerts by similarity: each pair of alerts is compared feature by
feature, source, target, port, attack class and time, with a weight and an
optional minimum for each, and an alert joins the meta-alert it is most
similar to if the weighted score passes a threshold,

.. math::

    \mathrm{sim}(a, b) = \frac{\sum_j w_j\,s_j(a, b)}{\sum_j w_j},

otherwise it starts a new one. Time similarity decays as
:math:`e^{-|\Delta t| / \tau}`.

Correlate the alerts of two toy sensors, Snort and Bro, over a scan.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection
network = csk.network

# %%
# Two sensors, one scan
# ---------------------

normal = network.benign_traffic(60.0, 2.0, seed=1)
targets = [network.host_address(2, i) for i in range(20, 30)]
scan = network.scan_traffic("198.51.100.7", targets, [22, 23], start=10.0, seed=2)
traffic = network.merge_traffic(normal, scan)
rule = 'alert tcp 198.51.100.0/24 any -> 203.0.113.0/24 any (msg:"scan"; flags:S;)'
snort_alerts = detection.snort(traffic, [rule]).alerts
bro_alerts = detection.bro(traffic, scan_threshold=5).notices
stream = sorted(snort_alerts + bro_alerts, key=lambda a: a.time)
assert len(snort_alerts) == 20 and len(bro_alerts) == 1

# %%
# Meta-alerts
# -----------

result = detection.correlate_alerts(stream, threshold=0.6)
assert len(result.meta_alerts) < len(stream) / 4
largest = max(result.meta_alerts, key=lambda m: len(m.alerts))
assert largest.sources == ("198.51.100.7",) and largest.sensors == ("bro", "snort")
print(
    f"{result.alerts} alerts -> {len(result.meta_alerts)} meta-alerts "
    f"({result.reduction:.0%} fewer)"
)

fig, ax = plt.subplots(figsize=(6.5, 3.2))
visualizers.plot_meta_alerts(result, ax=ax)
ax.set_title("Alerts fused into incidents")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise the threshold until each target gets its own meta-alert. Which
# feature weight would you change, instead, to keep one incident per
# scanner however many hosts it touches?
#
# A worked solution is in :doc:`/exercises/detection`.
