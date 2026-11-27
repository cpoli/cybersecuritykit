r"""
Jung, Paxson, Berger and Balakrishnan's threshold random walk (2004)
====================================================================

A scanner probes addresses it does not know, so most of its first-contact
connections fail; a benign host mostly connects to servers that exist.
Jaeyeon Jung, Vern Paxson, Arthur Berger and Hari Balakrishnan turned this
into Wald's sequential probability ratio test. Each first contact to a new
destination multiplies a likelihood ratio by :math:`\theta_1/\theta_0` on
success or :math:`(1-\theta_1)/(1-\theta_0)` on failure, and the walk stops
when it crosses

.. math::

    \eta_1 = \frac{\beta}{\alpha}, \qquad
    \eta_0 = \frac{1 - \beta}{1 - \alpha}.

With :math:`\theta_0 = 0.8`, :math:`\theta_1 = 0.2`, a 1% false-positive
target and 99% detection, Wald's approximation puts the mean at 5.4
attempts for a scanner, far fewer than threshold-count detectors needed.

Run the walk on simulated benign traffic with a slow scan mixed in.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection
network = csk.network

# %%
# Expected attempts
# -----------------

expected = detection.trw_expected_attempts()
assert round(expected.scanner, 1) == 5.4
# The parameters are symmetric, so a benign host is cleared as quickly.
assert abs(expected.benign - expected.scanner) < 1e-10
print(f"E[N | scanner] = {expected.scanner:.2f}, E[N | benign] = {expected.benign:.2f}")

# %%
# Simulated traffic
# -----------------
# Eight clients spread their requests over six servers; the scanner sweeps
# forty addresses on port 445, none of which runs the service.

targets = [network.host_address(2, i) for i in range(20, 60)]
scan = network.scan_traffic("198.51.100.7", targets, [445], start=10.0, rate=2.0, seed=2)
normal = network.benign_traffic(60.0, 5.0, servers=6, seed=1)
result = detection.threshold_random_walk(network.merge_traffic(normal, scan))
assert result.scanners == ("198.51.100.7",)
caught = next(d for d in result.decisions if d.source == "198.51.100.7")
assert caught.decision == "scanner" and caught.attempts <= 6
cleared = [d for d in result.decisions if d.decision == "benign"]
assert len(cleared) == 8 and all(d.label == "benign" for d in cleared)
print(f"scanner flagged after {caught.attempts} first contacts, {len(cleared)} clients cleared")

fig, ax = plt.subplots(figsize=(6.5, 3.8))
visualizers.plot_trw(result, ax=ax)
ax.set_title("Threshold random walk per source")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Let a third of the scanned addresses answer on port 445. How many attempts
# does the walk now need, and how does that compare with Wald's estimate for
# a scanner whose success rate equals that fraction?
#
# A worked solution is in :doc:`/exercises/detection`.
