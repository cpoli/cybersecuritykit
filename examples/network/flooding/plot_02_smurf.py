r"""
The Smurf attack (CERT CA-1998-01)
==================================

An ICMP echo request to a network's broadcast address is answered by every
host on it. If the router in front of that network forwards *directed
broadcasts* from outside, an attacker who forges the victim's address turns
one request into one reply per host, all aimed at the victim. CERT warned of
the ``smurf`` program in January 1998, and RFC 2644 (1999) made routers drop
directed broadcasts by default.

Run the attack through an amplifier network of 100 hosts, with and without
directed broadcast.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# The amplifier
# -------------

open_net = network.smurf_attack(hosts=100, respond=0.9, seed=1)
closed = network.smurf_attack(hosts=100, respond=0.9, directed_broadcast=False, seed=1)
assert 80 < open_net.amplification < 100
assert closed.replies == 0
print(f"{open_net.requests} requests -> {open_net.replies} replies, A = {open_net.amplification}")

# %%
# The victim's view
# -----------------

fig, axes = plt.subplots(1, 2, figsize=(11, 3.8), sharey=True)
visualizers.plot_traffic(open_net.traffic, bin_width=0.5, ax=axes[0])
axes[0].set_title("directed broadcast forwarded")
visualizers.plot_traffic(closed.traffic, bin_width=0.5, ax=axes[1])
axes[1].set_title("RFC 2644 default")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Show that the amplification equals the mean number of hosts that answer,
# then find the bandwidth that reaches a victim if the attacker sends
# 1 Mbit/s through five such networks.
#
# A worked solution is in :doc:`/exercises/network`.
