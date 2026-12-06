r"""
Warner's randomized response (Warner, 1965)
===========================================

A survey that asks a sensitive question directly gets evasive answers. Stanley
Warner's fix lets every respondent lie on purpose. Each one privately spins a
spinner and, with probability :math:`p`, answers "do you belong to group A?",
otherwise "do you *not* belong to group A?". The interviewer never learns
which question was answered. If :math:`\lambda` is the fraction of "yes"
answers, the share :math:`\pi` of group A is still estimated without bias by

.. math::

   \hat\pi = \frac{\lambda - (1 - p)}{2p - 1},
   \qquad
   \operatorname{Var}\hat\pi = \frac{\pi(1-\pi)}{n} + \frac{p(1-p)}{n(2p-1)^2}.

The second term is the price of deniability. It also gives a
:math:`\varepsilon`-differential privacy guarantee with
:math:`\varepsilon = \ln(p / (1 - p))`, four decades before the definition.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.privacy.visualizers import plot_randomized_response

privacy = csk.privacy

# %%
# One survey
# ----------
# A synthetic population of 2,000 people, a quarter of whom belong to the
# sensitive group. With :math:`p = 0.75`, each answer is a coin weighted
# three to one, and nobody can be convicted by their own "yes".

answers = [i % 4 == 0 for i in range(2000)]
survey = privacy.randomized_response(answers, 0.75, seed=1965)
print(f"true share {survey.true_fraction:.3f}, observed yes {survey.yes_fraction:.3f}")
print(
    f"estimate {survey.estimate:.3f} +- {survey.standard_error:.3f}, epsilon {survey.epsilon:.2f}"
)
assert abs(survey.estimate - 0.25) < 3 * survey.standard_error

# %%
# Privacy against precision
# -------------------------
# As :math:`p` moves toward :math:`1/2`, the answers say less about any one
# person and :math:`\varepsilon` falls, but the standard error grows like
# :math:`1/|2p - 1|`. Every estimate still covers the truth.

designs = [0.6, 0.7, 0.8, 0.9, 0.95]
results = [privacy.randomized_response(answers, p, seed=1965) for p in designs]
for r in results:
    print(f"p = {r.p:.2f}: estimate {r.estimate:.3f} +- {r.standard_error:.3f}")
    assert abs(r.estimate - 0.25) < 3 * r.standard_error
errors = [r.standard_error for r in results]
assert errors == sorted(errors, reverse=True)
for r in results:
    theory = privacy.warner_variance(0.25, r.p, 2000) ** 0.5
    assert abs(r.standard_error - theory) < 0.1 * theory

ax = plot_randomized_response(results)
ax.set_title("Randomized response on 2,000 synthetic respondents")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# For :math:`\pi = 0.25` and :math:`n = 2000`, find the :math:`p` at which the
# deniability term of the variance equals the sampling term, and give the
# :math:`\varepsilon` of that design.
#
# A worked solution is in :doc:`/exercises/privacy`.
