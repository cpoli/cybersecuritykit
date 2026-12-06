r"""
Axelsson's base-rate fallacy in intrusion detection (2000)
==========================================================

Stefan Axelsson applied Bayes' theorem to an alarm. If intrusions are rare,
a base rate :math:`P(I)` of a few in a hundred thousand events, then

.. math::

    P(I \mid A) = \frac{P(A \mid I)\,P(I)}
    {P(A \mid I)\,P(I) + P(A \mid \neg I)\,(1 - P(I))},

and even a perfect detection rate gives mostly false alarms unless the
false-alarm rate is as small as the base rate itself. His worked example:
a site logging a million audit records a day, with two intrusions of ten
records each, has :math:`P(I) = 2 \times 10^{-5}`. A detector with a 1%
false-alarm rate is then right about one alarm in five hundred.

Reproduce the example and find the false-alarm rate a useful detector needs.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.detection import visualizers

detection = csk.detection

# %%
# Axelsson's site
# ---------------

base = 2 * 10 / 1_000_000
loose = detection.bayesian_detection_rate(base, 1.0, 0.01)
assert abs(loose.p_intrusion_given_alarm - 0.002) < 1e-4
print(
    f"FPR 1%: P(I|A) = {loose.p_intrusion_given_alarm:.4f}, "
    f"{loose.false_per_true:.0f} false alarms per true one"
)

# %%
# The false-alarm rate needed
# ---------------------------
# For two alarms in three to be real, the false-alarm rate must fall to the
# order of the base rate, about 1e-5, the figure Axelsson reports.

needed = detection.required_false_alarm_rate(base, 1.0, 2 / 3)
assert 9e-6 < needed < 1.1e-5
tight = detection.bayesian_detection_rate(base, 1.0, needed)
assert abs(tight.p_intrusion_given_alarm - 2 / 3) < 1e-10
assert tight.p_benign_given_quiet == 1.0
print(f"needed FPR {needed:.2e}")

fprs = [10 ** (-k / 4) for k in range(4, 29)]
fig, ax = plt.subplots(figsize=(6, 3.8))
visualizers.plot_base_rate([2e-5, 1e-4, 1e-3], fprs, ax=ax)
ax.set_title("Bayesian detection rate, perfect detector")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# With a detection rate of 0.7 instead of 1, what false-alarm rate keeps
# :math:`P(I \mid A)` at 2/3 for Axelsson's base rate? How much does the
# detection rate matter compared with the false-alarm rate?
#
# A worked solution is in :doc:`/exercises/detection`.
