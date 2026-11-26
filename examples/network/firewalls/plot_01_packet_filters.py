r"""
Stateless and stateful packet filters (Cheswick and Bellovin, 1994)
===================================================================

A packet filter applies the first rule that matches and otherwise a
default, which should be deny. A stateless filter cannot tell a reply from a
forgery, so it admits inbound TCP with the ACK bit set, on the theory that
such packets belong to connections opened from inside. Cheswick and
Bellovin's *Firewalls and Internet Security* explains this "established"
test and its weakness: a lone forged ACK passes it too. A stateful filter
remembers the SYNs it let out and admits only packets of those connections.

Filter one genuine connection and one forged ACK both ways.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# Rules and packets
# -----------------

inside = "192.0.2.0/24"
rules = [
    network.FirewallRule("allow", "tcp", src=inside, name="outbound"),
    network.FirewallRule("allow", "tcp", dst=inside, established=True, name="replies"),
]
client, server, attacker = "192.0.2.10", "203.0.113.80", "198.51.100.66"
packets = [
    network.Packet(0.0, client, server, "tcp", 40000, 80, "S"),
    network.Packet(0.1, server, client, "tcp", 80, 40000, "SA"),
    network.Packet(0.2, client, server, "tcp", 40000, 80, "A"),
    network.Packet(0.3, attacker, client, "tcp", 4444, 22, "A", label="attack"),
    network.Packet(0.4, attacker, client, "tcp", 4444, 22, "S", label="attack"),
]

# %%
# The forged ACK
# --------------

stateless = network.filter_packets(rules, packets)
stateful = network.filter_packets(rules, packets, stateful=True)
assert stateless.decisions == ("allow", "allow", "allow", "allow", "deny")
assert stateful.decisions == ("allow", "allow", "allow", "deny", "deny")
print("stateless:", stateless.decisions)
print("stateful: ", stateful.decisions)

labels = [f"{p.src.split('.')[-1]}->{p.dst.split('.')[-1]} {p.flags}" for p in packets]
fig, ax = plt.subplots(figsize=(7, 3))
for row, result in enumerate((stateless, stateful)):
    colours = ["#16a34a" if d == "allow" else "#dc2626" for d in result.decisions]
    ax.scatter(range(len(packets)), [row] * len(packets), c=colours, s=120)
ax.set(xticks=range(len(packets)), yticks=[0, 1], yticklabels=["stateless", "stateful"])
ax.set_xticklabels(labels, rotation=20)
ax.set_ylim(-0.5, 1.5)
ax.set_title("Green: allowed; red: denied")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Add a UDP DNS reply from ``203.0.113.53`` port 53 to the client. Which
# filter admits it, which rule decides, and why does "established" not help?
#
# A worked solution is in :doc:`/exercises/network`.
