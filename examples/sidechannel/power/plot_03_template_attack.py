r"""
Chari, Rao and Rohatgi's template attack (2002)
===============================================

An attacker with a copy of the device can do better than statistics over
many victim traces. Suresh Chari, Josyula Rao and Pankaj Rohatgi profiled
the copy first: for every value of the targeted byte they fit a multivariate
Gaussian, a *template*, to the samples that leak it. A few victim traces are
then classified by maximum likelihood.

Build templates on a profiling device and break a victim with 10 traces.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.sidechannel.visualizers import plot_key_scores

# %%
# Profiling
# ---------
# 3000 traces from a device whose key the attacker sets herself.

profiling = csk.sidechannel.aes_power_traces(bytes(16), 3000, seed=1)
templates = csk.sidechannel.build_templates(profiling, bytes(16), 5, points=2)
print(f"templates use samples {templates.points}")

# %%
# Matching
# --------
# Ten traces from the victim, whose key byte 5 is 0x05.

victim = csk.sidechannel.aes_power_traces(bytes(range(16)), 10, seed=2)
guess = csk.sidechannel.template_attack(templates, victim)
print(f"most likely key byte: {guess.key_byte:#04x}")
assert guess.key_byte == 5

fig, ax = plt.subplots(figsize=(8, 3.5))
plot_key_scores(guess, ax=ax, correct=5, title="Template log-likelihood, 10 victim traces")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Find the fewest victim traces with which the template attack still wins,
# and compare it with the number DPA needs on the same byte.
#
# A worked solution is in :doc:`/exercises/sidechannel`.
