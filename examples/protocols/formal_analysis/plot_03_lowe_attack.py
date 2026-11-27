r"""
Seventeen years to find a flaw (Lowe's attack, 1995)
====================================================

The Needham-Schroeder public-key protocol had a BAN proof and seventeen
years of use when Gavin Lowe encoded it in CSP and asked the FDR model
checker whether Bob could finish a run with Alice when Alice had never run
with Bob. FDR found a six-message trace: Alice talks to a dishonest ``I``,
who replays her messages to Bob as Alice. The fix, now called
Needham-Schroeder-Lowe, adds Bob's name to his reply.

Replay the attack, check the fix, and rediscover the attack by searching the
states of a small model.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# The man-in-the-middle run
# -------------------------
# ``I(A)`` is the intruder posing as Alice. Bob believes he talks to Alice
# and ``I`` learns Bob's nonce ``Nb``.

attack = csk.protocols.lowe_attack()
assert attack.bob_fooled and attack.nonce_leaked
fixed = csk.protocols.lowe_attack(fixed=True)
assert fixed.rejected_at == 4 and not fixed.bob_fooled

# %%
# Finding it mechanically
# -----------------------
# A breadth-first search over the states of one Alice, one Bob and the
# intruder finds an attack trace for NSPK and exhausts the state space of
# the fixed protocol without one.

nspk = csk.protocols.model_check("nspk")
nsl = csk.protocols.model_check("nsl")
print(f"NSPK: attack={nspk.attack_found}, {nspk.states} states, trace of {len(nspk.trace)}")
print(f"NSL:  attack={nsl.attack_found}, {nsl.states} states")
assert nspk.attack_found and not nsl.attack_found

fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
plot_sequence_diagram(attack.transcript, ax=axes[0], title="Lowe's attack on NSPK")
plot_sequence_diagram(fixed.transcript, ax=axes[1], title="NSL: Alice sees the wrong name")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Compare the trace the model checker found with the hand-written attack.
# Which messages are missing, and why does a shorter trace already break the
# protocol?
#
# A worked solution is in :doc:`/exercises/protocols`.
