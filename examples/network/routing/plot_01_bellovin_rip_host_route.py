r"""
A forged RIP host route (Bellovin, 1989)
========================================

RIP (RFC 1058) believes every response it hears: it adds one hop to the
advertised metric and installs the route if it is new or shorter. Steven
Bellovin pointed out that an attacker on any attached network can advertise
a host route, a ``/32``, to one server. Longest-prefix match then sends that
server's traffic to the attacker while every other address in the network
still routes normally, so nobody else notices.

Forge the host route against a trusting router and a skeptical one that
refuses host routes and routes to its own networks.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# The router's table
# ------------------

table = network.RoutingTable(
    (
        network.Route("192.0.2.0/24", "192.0.2.1", 0, "connected"),
        network.Route("203.0.113.0/24", "198.51.100.1", 2, "rip"),
    )
)
attacker = "198.51.100.66"
adverts = [("203.0.113.10/32", 0), ("192.0.2.0/24", 0), ("198.51.100.128/25", 3)]

# %%
# Trusting and skeptical routers
# ------------------------------

trusting = network.rip_update(table, adverts, sender=attacker)
skeptical = network.rip_update(table, adverts, sender=attacker, skeptical=True)
assert trusting.table.lookup("203.0.113.10").next_hop == attacker
assert trusting.table.lookup("203.0.113.11").next_hop == "198.51.100.1"
assert skeptical.table.lookup("203.0.113.10").next_hop == "198.51.100.1"
for name, update in (("trusting", trusting), ("skeptical", skeptical)):
    print(name, "accepted", [r.prefix for r in update.accepted])

servers = [f"203.0.113.{i}" for i in range(1, 21)]
fig, ax = plt.subplots(figsize=(7, 3))
for row, update in enumerate((trusting, skeptical)):
    hops = [update.table.lookup(s).next_hop == attacker for s in servers]
    ax.scatter(range(1, 21), [row] * 20, c=["#dc2626" if h else "#16a34a" for h in hops], s=60)
ax.set(
    yticks=[0, 1],
    yticklabels=["trusting", "skeptical"],
    xlabel="203.0.113.x",
    title="Red: routed to the attacker",
)
ax.set_ylim(-0.5, 1.5)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The skeptical router still accepted ``198.51.100.128/25``. Which servers
# does that route steal, and what further check would refuse it?
#
# A worked solution is in :doc:`/exercises/network`.
