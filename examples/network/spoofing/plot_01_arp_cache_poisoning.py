r"""
ARP cache poisoning (RFC 826, 1982)
===================================

ARP maps an IPv4 address to an Ethernet address and authenticates nothing.
RFC 826's reception algorithm *merges* first: if the sender's IP is already
in the cache, its hardware address is overwritten, whether or not the packet
was meant for this host. A forged reply that claims the gateway's address
with the attacker's MAC therefore rewrites the victim's entry, and the
attacker relays the victim's traffic until the real gateway speaks again.

Poison one cache by hand, then run the timed simulation with RFC 826
caches and with a static entry for the gateway.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

network = csk.network

# %%
# One forged reply
# ----------------
# The victim already knows the gateway. A reply from the attacker that claims
# the gateway's IP overwrites the entry, by the merge rule.

gateway_mac, attacker_mac = network.documentation_mac(1), network.documentation_mac(0x66)
cache = network.ArpCache(network.VICTIM, ((network.GATEWAY, gateway_mac),))
forged = network.ArpPacket(
    "reply", network.GATEWAY, attacker_mac, network.VICTIM, network.documentation_mac(0x10)
)
poisoned = network.arp_receive(cache, forged)
assert poisoned.resolve(network.GATEWAY) == attacker_mac
print("gateway now at", poisoned.resolve(network.GATEWAY))

# %%
# A minute on the LAN
# -------------------
# The attacker re-poisons every 2 s; the gateway refreshes the victim every
# 30 s. With RFC 826 caches nearly every frame goes to the attacker; with a
# static entry, none does.

results = {policy: network.arp_poison(policy=policy, seed=1) for policy in network.ARP_POLICIES}
assert results["rfc826"].fraction > 0.9
assert results["static"].intercepted == 0

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.bar(list(results), [r.fraction for r in results.values()], color=["#dc2626", "#16a34a"])
ax.set(ylim=(0, 1), ylabel="frames intercepted", title="Gateway-bound frames in 60 s")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Lengthen ``poison_interval`` towards ``refresh_interval`` and find where the
# intercepted fraction drops below one half. Explain why the answer depends
# on the ratio of the two intervals.
#
# A worked solution is in :doc:`/exercises/network`.
