r"""
Trust management with PolicyMaker (Blaze, Feigenbaum and Lacy, 1996)
====================================================================

An access control list binds rights to names, so a server that receives a
signed request must first find out whose key it is. Blaze, Feigenbaum and
Lacy skipped that step. Local policy and signed credentials are both
assertions of the form "this authorizer trusts these keys for actions
meeting these conditions", and a compliance checker asks whether the
policy, through some chain of credentials, supports the request:

.. math::

   \text{POLICY} \to k_1 \to k_2 \to \dots \to k_{\text{requester}}.

Signature verification is assumed done here; see blockchainkit's
`RSA signature entry <https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#rsa-and-the-public-trapdoor>`_.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_decisions

access = csk.access

# %%
# A delegation chain
# ------------------
# The local policy trusts the bank's key for payments up to "small". The
# bank's credential delegates to Alice's key, and nobody vouches for Mallory.

chain = [
    access.assertion(access.POLICY, ["bank_key"], {"action": {"pay"}, "amount": {"small"}}),
    access.assertion("bank_key", ["alice_key"], {"action": {"pay"}}),
]
result = access.compliance_check(chain, ["alice_key"], {"action": "pay", "amount": "small"})
print(result)
assert result.complies and result.used == (1, 0)
assert not access.compliance_check(
    chain, ["alice_key"], {"action": "pay", "amount": "large"}
).complies
assert not access.compliance_check(
    chain, ["mallory_key"], {"action": "pay", "amount": "small"}
).complies

# %%
# Thresholds
# ----------
# Large payments need two of three officers to sign.

two_of_three = [
    access.assertion(access.POLICY, ["o1", "o2", "o3"], {"amount": {"large"}}, threshold=2)
]
requests = [["o1"], ["o1", "o3"], ["o2", "o3"], ["o3"]]
decisions = [
    access.compliance_check(two_of_three, keys, {"amount": "large"}).complies for keys in requests
]
assert decisions == [False, True, True, False]

ax = plot_decisions(decisions, ["+".join(k) for k in requests], title="2-of-3 officers")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Add a credential in which ``o1`` delegates to ``deputy`` for large
# payments. Which pairs of keys now comply? Does ``deputy`` alone?
#
# A worked solution is in :doc:`/exercises/access`.
