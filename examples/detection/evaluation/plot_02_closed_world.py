r"""
Sommer and Paxson's closed-world assumption (2010)
==================================================

Machine learning excels at finding things that look like what it was
trained on. Robin Sommer and Vern Paxson argued that anomaly detection asks
the opposite: to find novel attacks, a model must treat everything unseen
as hostile, a closed-world assumption that network traffic violates every
day as users adopt new services. Each new benign service then becomes a
false alarm, and with the base rates of :doc:`Axelsson's fallacy
</api/gallery/detection/statistics/plot_02_base_rate_fallacy>` the alarms
swamp the analyst. The semantic gap between an alarm and what it means for
the site makes the false alarms costly to triage.

Learn the services seen in one week of simulated traffic and flag anything
else in the next.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection
network = csk.network

# %%
# Week one, week two
# ------------------
# In week two the site brings four more servers online.

week1 = detection.flows(network.benign_traffic(60.0, 2.0, servers=2, seed=1))
week2 = detection.flows(network.benign_traffic(60.0, 2.0, servers=6, seed=2))
attack = detection.flows(network.scan_traffic("198.51.100.7", ["203.0.113.99"], [23], seed=3))
same = detection.closed_world_detector(week1, week1)
assert same.confusion.fp == 0
result = detection.closed_world_detector(week1, week2 + attack)
assert result.confusion.tp == 1 and result.confusion.fp > 0
assert result.novel_benign and not set(result.novel_benign) & result.known
print(f"known services {sorted(result.known)}")
print(f"novel benign services {list(result.novel_benign)}")
print(
    f"1 attack caught, {result.confusion.fp} false alarms "
    f"(precision {result.confusion.precision:.2f})"
)

# %%
# Growth of the false alarms
# --------------------------

counts = [2, 3, 4, 6, 8]
fps = [
    detection.closed_world_detector(
        week1, detection.flows(network.benign_traffic(60.0, 2.0, servers=k, seed=2))
    ).confusion.fp
    for k in counts
]
assert fps[0] == 0 and fps == sorted(fps)

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.plot(counts, fps, "o-", color="#dc2626")
ax.set(
    xlabel="servers in week two",
    ylabel="false alarms",
    title="A closed-world detector in an open world",
)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Retrain the detector on weeks one and two together and test on a week
# three with eight servers. Does retraining ever catch up, and what attack
# could hide inside the services it has learned?
#
# A worked solution is in :doc:`/exercises/detection`.
