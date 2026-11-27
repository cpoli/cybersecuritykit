r"""
Membership inference with shadow models (Shokri et al., 2017)
=============================================================

A trained model is a summary of its training set, and a model that has
memorised its data is more confident on the records it saw. Reza Shokri,
Marco Stronati, Congzheng Song and Vitaly Shmatikov turned that into an
attack with only query access. The attacker trains *shadow models* on data
from the same distribution, where it knows who was in and who was out,
learns how a member's confidence looks, and applies the rule to the target:

.. math::

   \text{member}(x, y) \iff \Pr_{\text{model}}[y \mid x] > \tau,
   \qquad
   \text{advantage} = \Pr[\text{TP}] - \Pr[\text{FP}].

Here the model is a lookup table over eight binary features, an extreme
memoriser, and the defence is a differentially private table.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_membership_scores

privacy = csk.privacy

# %%
# A memorising model
# ------------------
# 200 synthetic records train a histogram classifier; 200 more from the same
# distribution are kept out. The shadow models give the attacker its
# threshold :math:`\tau`.

members = privacy.synthetic_records(200, seed=2017)
outsiders = privacy.synthetic_records(200, seed=2018)
model = privacy.train_histogram(members)
attack = privacy.membership_inference(model, members, outsiders, seed=1)
print(f"threshold {attack.threshold:.2f}: accuracy {attack.accuracy:.2f}")
print(f"advantage {attack.advantage:.2f}")
assert attack.advantage > 0.2

# %%
# A differentially private model
# ------------------------------
# Laplace noise on every cell count makes the table :math:`\varepsilon`-DP;
# by the definition, the attack's advantage is then at most
# :math:`e^\varepsilon - 1`. At :math:`\varepsilon = 0.1` the attacker barely
# beats a coin.

advantages = {}
for epsilon in (4.0, 1.0, 0.1):
    noisy = privacy.train_histogram(members, epsilon=epsilon, seed=1)
    result = privacy.membership_inference(noisy, members, outsiders, seed=1)
    advantages[epsilon] = result.advantage
    print(f"epsilon {epsilon}: advantage {result.advantage:.2f}")
assert advantages[0.1] < attack.advantage / 4
assert advantages[4.0] > advantages[0.1]

ax = plot_membership_scores(attack)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Train the non-private model on 2,000 members instead of 200. Why does the
# advantage shrink even without noise?
#
# A worked solution is in :doc:`/exercises/privacy`.
