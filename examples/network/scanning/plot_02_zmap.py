r"""
ZMap: Internet-wide scanning in under an hour (2013)
====================================================

Durumeric, Wustrow and Halderman's ZMap sends one probe per target as fast
as the link allows and keeps no per-target state. To spread the load it
visits addresses in a pseudorandom order that needs two integers of state:
it walks the cyclic group modulo a prime :math:`p` just above the address
space, :math:`x_{k+1} = g x_k \bmod p`, with :math:`g` a primitive root.
At the gigabit line rate of about 1.49 million minimum-size frames a
second, a scan of all of IPv4 takes about 48 minutes.

Permute a documentation /24, check it is a permutation, and time scans.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# A cyclic permutation
# --------------------

order = network.cyclic_scan_order("198.51.100.0/24", seed=1)
assert order.prime == network.scan_prime(256) == 257
assert sorted(order.addresses) == sorted(network.host_address(1, i) for i in range(256))
print(f"g = {order.generator}, first four:", order.addresses[:4])

# %%
# How long a scan takes
# ---------------------

full = network.internet_scan_time()
assert 45 * 60 < full.seconds < 50 * 60
rates = [1e3, 1e4, 1e5, network.GIGABIT_LINE_RATE, 10 * network.GIGABIT_LINE_RATE]
hours = [network.internet_scan_time(rate=r).seconds / 3600 for r in rates]
print(f"IPv4 at gigabit line rate: {full.seconds / 60:.0f} minutes")

fig, axes = plt.subplots(1, 2, figsize=(11, 3.8))
visualizers.plot_scan_order(order, ax=axes[0])
axes[1].loglog(rates, hours, "o-", color="#2563eb")
axes[1].axhline(1, color="grey", linestyle=":")
axes[1].set(xlabel="probes per second", ylabel="hours for all of IPv4")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The order needs only :math:`g`, :math:`x_0` and the current element. Show
# that :math:`g = 3` is a primitive root mod 257 and count the primitive roots
# a seed can choose from.
#
# A worked solution is in :doc:`/exercises/network`.
