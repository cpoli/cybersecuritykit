r"""
Agreeing on a key in public (Diffie-Hellman, 1976)
==================================================

Whitfield Diffie and Martin Hellman showed that two parties who share no
secret can agree on one over a channel everybody reads: each publishes
:math:`g^x \bmod p` and keeps :math:`x`. An eavesdropper has to solve a
discrete logarithm. An *active* attacker does not: she sits in the middle and
runs one exchange with each side.

Agree on a key, time the eavesdropper's discrete logarithm as the group
grows, then let Mallory into the middle and see how a signature on each
public value catches her.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# Two parties, one shared secret
# ------------------------------
# The group is a toy 32-bit safe prime :math:`p = 2q + 1`; real groups have
# 2048 bits or more.

group = csk.protocols.dh_group(32, seed=1)
alice = csk.protocols.dh_keypair(group, seed=10)
bob = csk.protocols.dh_keypair(group, seed=20)
shared = csk.protocols.dh_shared_secret(alice, bob.public)
assert shared == csk.protocols.dh_shared_secret(bob, alice.public)
print(f"p = {group.p}, g = {group.g}, shared secret = {shared}")

# %%
# What the eavesdropper has to do
# -------------------------------
# Recovering :math:`x` from :math:`g^x` by baby-step giant-step costs about
# :math:`\sqrt{q}` steps, so every four extra bits double the work.

bits = [16, 20, 24, 28, 32]
steps = []
for b in bits:
    g = csk.protocols.dh_group(b, seed=3)
    target = pow(g.g, g.q - 5, g.p)
    log = csk.protocols.discrete_log(g, target)
    assert pow(g.g, log.exponent, g.p) == target
    steps.append(log.steps)
print(dict(zip(bits, steps, strict=True)))

# %%
# The man in the middle
# ---------------------
# Mallory answers Alice as Bob and Bob as Alice. Each side completes an
# exchange, but with Mallory, who holds both keys and can read and re-encrypt
# every message.

attack = csk.protocols.dh_mitm(seed=1)
assert attack.alice_secret != attack.bob_secret
assert attack.mallory_secrets == (attack.alice_secret, attack.bob_secret)
assert not attack.detected

signed = csk.protocols.dh_mitm(authenticated=True, seed=1)
assert signed.detected
print("signed exchange detects Mallory:", signed.detected)

fig, axes = plt.subplots(1, 3, figsize=(13, 4))
axes[0].semilogy(bits, steps, "o-", color="#2563eb")
axes[0].set(
    xlabel="group size (bits)",
    ylabel="baby-step giant-step steps",
    title="Passive attacker: discrete log",
)
plot_sequence_diagram(attack.transcript, ax=axes[1], title="Unauthenticated: Mallory wins")
plot_sequence_diagram(signed.transcript, ax=axes[2], title="Signed values: forgery detected")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# With the toy group ``DHGroup(23, 11, 5)``, Alice picks 6 and Bob picks 15.
# Compute the shared secret by hand and check it with
# :func:`~cybersecuritykit.protocols.systems.diffie_hellman.dh_shared_secret`.
#
# A worked solution is in :doc:`/exercises/protocols`.
