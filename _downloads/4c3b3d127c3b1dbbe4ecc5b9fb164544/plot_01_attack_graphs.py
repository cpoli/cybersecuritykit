r"""
Attack graphs by model checking (Sheyner et al., 2002)
======================================================

Sheyner, Haines, Jha, Lippmann and Wing wrote each exploit on a network as a
rule: if the attacker holds its preconditions, he gains its postconditions. A
model checker then enumerates every state the attacker can reach, and the
smallest sets of exploits whose removal cuts every path to the goal tell the
defender what to fix first.

Build the graph for a toy three-host network, ``ws.test``, ``web.test`` and
``db.test``, where the goal is root on the database server.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# Exploits as rules
# -----------------

Exploit = csk.risk.Exploit
exploits = [
    Exploit("phish", frozenset({"internet"}), frozenset({"user@ws.test"})),
    Exploit("sshd overflow", frozenset({"internet"}), frozenset({"root@web.test"})),
    Exploit("rsh trust", frozenset({"root@web.test"}), frozenset({"user@db.test"})),
    Exploit("smb share", frozenset({"user@ws.test"}), frozenset({"user@db.test"})),
    Exploit("local overflow", frozenset({"user@db.test"}), frozenset({"root@db.test"})),
]
graph = csk.risk.attack_graph({"internet"}, exploits, "root@db.test")
print(len(graph.states), "states,", len(graph.edges), "edges,", graph.paths, "paths")
assert graph.reachable and graph.goal_states

# %%
# What to fix first
# -----------------
# Every route ends with the local overflow, so patching it alone is a critical
# set; otherwise one exploit must go from each of the two entry routes.

critical = csk.risk.minimal_critical_sets({"internet"}, exploits, "root@db.test")
print([sorted(c) for c in critical])
assert critical[0] == frozenset({"local overflow"})
assert all(len(c) <= 2 for c in critical)
patched = [e for e in exploits if e.name != "local overflow"]
assert not csk.risk.attack_graph({"internet"}, patched, "root@db.test").reachable

counts = {}
for c in critical:
    for name in c:
        counts[name] = counts.get(name, 0) + 1
fig, ax = plt.subplots(figsize=(6, 3.5))
ax.barh(list(counts), list(counts.values()), color="#4c72b0")
ax.set_xlabel("minimal critical sets containing the exploit")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Add an exploit "vpn credential reuse" from ``user@ws.test`` straight to
# ``root@db.test``. Is patching the local overflow still enough on its own?
# What are the new minimal critical sets?
#
# A worked solution is in :doc:`/exercises/risk`.
