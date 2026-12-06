r"""
Passwords that cannot be tested offline (EKE, 1992)
===================================================

A password has little entropy. If a protocol sends anything an eavesdropper
can check a guess against, such as a challenge and its keyed response, she
records one login and tries a dictionary at leisure. Steven Bellovin and
Michael Merritt's Encrypted Key Exchange encrypts *ephemeral*
Diffie-Hellman values under the password instead. Every guess decrypts them
to some plausible group element, so a recording rules out no candidate; an
attacker has to guess online, one login attempt per password.

Agree on a key with matching and mismatched passwords, then run the same
dictionary against a challenge-response login and against EKE.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# A key from a shared password
# ----------------------------

good = csk.protocols.eke_exchange("swordfish", "swordfish", seed=1)
bad = csk.protocols.eke_exchange("swordfish", "Swordfish", seed=1)
assert good.agreed and good.alice_key == good.bob_key
assert not bad.agreed

# %%
# The offline dictionary attack
# -----------------------------
# Against challenge-response the recording leaves exactly one candidate.
# Against EKE every word is still consistent with what was seen.

words = ["123456", "password", "qwerty", "letmein", "dragon", "monkey", "swordfish", "sunshine"]
plain = csk.protocols.dictionary_attack(words, "swordfish")
eke = csk.protocols.dictionary_attack(words, "swordfish", protocol="eke")
print(f"challenge-response: {plain.candidates} -> {plain.recovered!r}")
print(f"EKE: {len(eke.candidates)} candidates remain, recovered {eke.recovered!r}")
assert plain.recovered == "swordfish"
assert len(eke.candidates) == len(words) and eke.recovered is None

fig, axes = plt.subplots(1, 2, figsize=(12, 4))
plot_sequence_diagram(good.transcript, ax=axes[0], title="EKE: P(.) encrypts under the password")
axes[1].bar(
    ["challenge-response", "EKE"],
    [len(plain.candidates), len(eke.candidates)],
    color=["#dc2626", "#16a34a"],
)
axes[1].set(ylabel="passwords left after one recording", title=f"Dictionary of {len(words)} words")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Put a password that is not in the dictionary on the challenge-response
# login. What does the attack return, and what does that tell the attacker?
#
# A worked solution is in :doc:`/exercises/protocols`.
