r"""
Bayesian attack graphs (Poolsappasit, Dewri and Ray, 2012)
==========================================================

Poolsappasit, Dewri and Ray turned the attack graph into a Bayesian network.
Each node is an attacker state that holds with some probability: an AND node
needs all its parents and their exploits, an OR node any one of them. The
defender gets the unconditional risk of every state and, when an intrusion
detector reports one state, the updated risk of all the others.

The toy network: a shell on ``ws.test`` comes from a phishing email or from a
VPN weakness, and the database ``db.test`` falls from that shell.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# Unconditional risk
# ------------------
# Edge weights are the exploits' success probabilities; priors are the chances
# that the attacker holds the root states.

Node = csk.risk.BAGNode
nodes = [
    Node("shell@ws.test", "or", {"phish": 0.6, "vpn": 0.8}),
    Node("db.test", "and", {"shell@ws.test": 0.5}),
]
priors = {"phish": 0.3, "vpn": 0.1}
prior = csk.risk.bayesian_attack_graph(nodes, priors)
print({k: round(v, 4) for k, v in prior.unconditional.items()})
shell = 1 - (1 - 0.3 * 0.6) * (1 - 0.1 * 0.8)
assert abs(prior.unconditional["shell@ws.test"] - shell) < 1e-12
assert abs(prior.unconditional["db.test"] - 0.5 * shell) < 1e-12

# %%
# Evidence updates the whole graph
# --------------------------------
# A detector reports the database compromised. The shell must then hold, and
# the phishing route becomes the likelier explanation.

alarm = csk.risk.bayesian_attack_graph(nodes, priors, {"db.test": True})
print({k: round(v, 4) for k, v in alarm.posterior.items()})
assert alarm.posterior["shell@ws.test"] == 1.0
assert alarm.posterior["phish"] > alarm.posterior["vpn"] > priors["vpn"]

names = list(prior.unconditional)
fig, ax = plt.subplots(figsize=(6, 3.5))
x = range(len(names))
ax.bar([i - 0.2 for i in x], [prior.unconditional[n] for n in names], 0.4, label="no evidence")
ax.bar([i + 0.2 for i in x], [alarm.posterior[n] for n in names], 0.4, label="db.test compromised")
ax.set_xticks(list(x), names)
ax.set_ylabel("probability")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Instead the detector reports that ``ws.test`` is clean (the shell state is
# false). What is the posterior risk to the database, and why?
#
# A worked solution is in :doc:`/exercises/risk`.
