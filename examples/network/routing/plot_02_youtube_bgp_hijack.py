r"""
The YouTube BGP hijack (24 February 2008)
=========================================

Any autonomous system can originate any prefix, and BGP routers pass the
announcement on. Routers prefer the shorter AS path for the same prefix, but
forward along the *longest matching* prefix whatever its path. Pakistan
Telecom, meaning to block YouTube at home, announced a /24 inside YouTube's
/22; its upstream passed it on, and most of the Internet sent YouTube's
traffic to Pakistan for about two hours. Route origin validation (RPKI,
RFC 6811) lets an AS drop announcements from the wrong origin.

Hijack an equal prefix, a more specific one, and a more specific one
against a few validating ASes, on a random graph of documentation ASNs.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# Equal and more specific prefixes
# --------------------------------

graph = network.random_as_graph(12, extra_links=6, seed=1)
victim, attacker = graph.asns[0], graph.asns[7]
equal = network.bgp_hijack(graph, victim=victim, attacker=attacker)
specific = network.bgp_hijack(graph, victim=victim, attacker=attacker, more_specific=True)
assert 0 < equal.fraction < 1
assert specific.fraction == 1.0
print(f"{equal.announced}: {equal.fraction:.0%}; {specific.announced}: {specific.fraction:.0%}")

# %%
# Origin validation at the attacker's neighbours
# ----------------------------------------------
# If the ASes next to the attacker drop the invalid origin, the announcement
# never leaves.

guarded = network.bgp_hijack(
    graph,
    victim=victim,
    attacker=attacker,
    more_specific=True,
    validators=graph.neighbours(attacker),
)
assert guarded.hijacked == ()

fig, axes = plt.subplots(1, 3, figsize=(12, 4))
for ax, result in zip(axes, (equal, specific, guarded), strict=True):
    visualizers.plot_as_graph(graph, result, ax=ax)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Make three ASes far from the attacker validators instead of its neighbours,
# and compare the hijacked fraction. Why does where validation is deployed
# matter as much as how much of it there is?
#
# A worked solution is in :doc:`/exercises/network`.
