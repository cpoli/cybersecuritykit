r"""
DNS over HTTPS (RFC 8484, 2018)
===============================

Classic DNS sends every query in the clear over UDP port 53, so anyone on
the path reads the name of every site a user visits. DNS over HTTPS (DoH),
standardized in October 2018, carries the same messages inside HTTPS to a
resolver. The lookup is hidden, but the visit is not: the TLS handshake
names the site in its Server Name Indication unless Encrypted Client Hello
(ECH) hides it, and the destination address names it whenever that address
serves no other site the user visits.

Count what an on-path observer learns from eight visits, step by step.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.network import visualizers

network = csk.network

# %%
# Four configurations
# -------------------

labels = ["news", "mail", "shop", "bank", "video", "maps", "docs", "chat"]
names = [network.host_name(label) for label in labels]
views = [
    network.doh_observer(names, transport="udp53", seed=1),
    network.doh_observer(names, transport="doh", seed=1),
    network.doh_observer(names, transport="doh", ech=True, seed=1),
    network.doh_observer(names, transport="doh", ech=True, hosts_per_address=4, seed=1),
]
view_labels = ["UDP 53", "DoH", "DoH + ECH", "DoH + ECH, CDN"]
assert [len(v.from_dns) for v in views] == [8, 0, 0, 0]
assert len(views[1].from_sni) == 8
assert views[2].fraction == 1.0 and views[2].from_address == views[2].identified
assert views[3].fraction == 0.0
for label, view in zip(view_labels, views, strict=True):
    print(f"{label:15} learned {len(view.identified)} of {len(view.visited)}")

fig, ax = plt.subplots(figsize=(7, 3.8))
visualizers.plot_observer_views(views, view_labels, ax=ax)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Keep ECH, put two names on each address, and drop ``chat`` from the
# visits. How many names does the observer learn, which ones, and why?
#
# A worked solution is in :doc:`/exercises/network`.
