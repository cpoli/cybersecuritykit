r"""
Password-composition policies (Komanduri et al., 2011)
======================================================

Sites demand eight characters, a digit, a capital and a symbol, on the theory
that rules make passwords harder to guess. Saranga Komanduri and colleagues
measured it: 12,000 participants created passwords under four policies, and
the simple ``basic16`` (sixteen characters, nothing else) beat the
``comprehensive8`` rules on guessability while being easier to use. Plain
entropy estimates such as

.. math::

   H = -\sum_x p(x) \log_2 p(x)

hide the difference; guessing metrics show it. Generate corpora under each
policy from the seeded model of user choice and compare them.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_guessing_metrics

auth = csk.auth

# %%
# Passwords under each policy
# ---------------------------
# Users satisfy a policy with the least effort: append digits, capitalize the
# first letter, add a second word or a trailing symbol.

for policy in auth.POLICIES:
    sample = auth.synthetic_corpus(4, policy=policy, seed=11)
    print(f"{policy:15s}", sample)
    assert all(auth.complies(p, policy) for p in sample)

# %%
# Measuring guessability
# ----------------------
# Each corpus has 3,000 passwords drawn with the same vocabulary. The
# ``basic16`` corpus scores highest on every metric.

metrics = {
    policy: auth.guessing_metrics(auth.synthetic_corpus(3000, policy=policy, seed=2011))
    for policy in auth.POLICIES
}
for policy, m in metrics.items():
    print(
        f"{policy:15s} H = {m.shannon:5.2f}  H_inf = {m.min_entropy:5.2f}  "
        f"lambda_10 = {m.success_rate:5.2f}  G_0.5 = {m.guesswork:5.2f} bits"
    )
assert metrics["basic16"].guesswork > metrics["comprehensive8"].guesswork
assert metrics["basic16"].min_entropy > metrics["none"].min_entropy

ax = plot_guessing_metrics(metrics)
ax.set_title("Guessing metrics by composition policy")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise the vocabulary size from 1,000 to 10,000 for every policy. Which metric
# moves most, and does the ranking of the policies change?
#
# A worked solution is in :doc:`/exercises/auth`.
