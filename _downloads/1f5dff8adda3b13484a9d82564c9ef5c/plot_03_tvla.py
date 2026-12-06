r"""
Test vector leakage assessment by Welch's t-test (2011)
=======================================================

Running every known attack is no way to certify a device. Goodwill, Jun,
Jaffe and Rohatgi proposed a test that needs no attack at all: record traces
for a fixed plaintext and for random ones, and compute Welch's :math:`t`
statistic at every sample. If any :math:`|t|` exceeds 4.5, the device leaks.

Run the test on an unmasked and a masked device.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_tvla

# %%
# Fixed versus random
# -------------------

key = bytes(range(16))


def assess(masked):
    fixed = csk.sidechannel.aes_power_traces(key, 2000, fixed=bytes(16), masked=masked, seed=1)
    random = csk.sidechannel.aes_power_traces(key, 2000, masked=masked, seed=2)
    return csk.sidechannel.tvla(fixed, random)


plain, masked = assess(False), assess(True)
print(f"unmasked max |t| = {plain.max_abs_t:.1f}, masked max |t| = {masked.max_abs_t:.1f}")
assert plain.leaks and not masked.leaks

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_tvla(plain, ax=ax, label="unmasked")
plot_tvla(masked, ax=ax, label="masked")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The masked device passes the first-order test but falls to second-order
# CPA. Square the centred traces sample by sample and run the test again,
# then multiply the centred mask and masked-value samples instead.
#
# A worked solution is in :doc:`/exercises/sidechannel`.
