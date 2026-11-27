r"""
Export-grade Diffie-Hellman (FREAK and Logjam, 2015)
====================================================

1990s export rules limited key exchange to 512 bits, and the export cipher
suites stayed in servers long after the rules lapsed. In 2015 the FREAK
(RSA) and Logjam (Diffie-Hellman) teams showed that a man in the middle
could ask a server for an export suite on the client's behalf, solve the
small discrete logarithm, and forge the Finished messages, because TLS 1.2
did not sign the chosen suite. Most export servers shared a few primes, so
one precomputation broke them all.

Repeat the attack at toy export sizes and see the cost climb, then apply the
fix: clients refuse small groups.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.protocols.visualizers import plot_sequence_diagram

# %%
# Downgrading to export DHE
# -------------------------
# Real export groups had 512 bits; here they have 16 to 32 bits, and the
# discrete logarithm runs within a budget of a million steps.

sizes = [16, 20, 24, 28, 32]
results = [csk.protocols.logjam_attack(export_bits=b) for b in sizes]
for b, r in zip(sizes, results, strict=True):
    print(f"{b} bits: success={r.success}, {r.dlog.steps} steps")
assert all(r.success for r in results)

too_big = csk.protocols.logjam_attack(export_bits=40)
assert not too_big.success

# %%
# The client-side fix
# -------------------
# Browsers responded by rejecting groups below 1024 bits.

refused = csk.protocols.logjam_attack(min_group_bits=1024)
assert refused.aborted and not refused.success

fig, axes = plt.subplots(1, 2, figsize=(13, 4))
axes[0].semilogy(sizes, [r.dlog.steps for r in results], "o-", color="#dc2626")
axes[0].set(
    xlabel="export group size (bits)",
    ylabel="discrete-log steps",
    title="Cost of breaking the export group",
)
plot_sequence_diagram(results[-1].transcript, ax=axes[1], title="Logjam man in the middle")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Extrapolate the steps at 32 bits to a 512-bit export group, assuming the
# cost grows as :math:`2^{b/2}`. Why did the real attack need a number field
# sieve precomputation instead?
#
# A worked solution is in :doc:`/exercises/protocols`.
