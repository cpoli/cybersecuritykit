r"""
Heavy-tailed breach sizes (Edwards, Hofmeyr and Forrest, 2016)
==============================================================

Edwards, Hofmeyr and Forrest fitted ten years of reported data breaches and
found that their sizes follow a lognormal distribution rather than a power
law, and that once the heavy tail is accounted for, breaches were not growing
in size or frequency. A few huge breaches are what heavy-tailed data looks
like, not a trend.

Draw synthetic breach sizes from each distribution and let the
log-likelihood-ratio test tell them apart.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# Lognormal data
# --------------
# A positive log-likelihood ratio favours the lognormal, and the small p-value
# says the preference is significant.

sizes = csk.risk.synthetic_breach_sizes(2_000, "lognormal", mu=10.0, sigma=2.0, seed=2026)
fit = csk.risk.breach_size_fit(sizes, xmin=1_000.0)
print(fit.preferred, round(fit.log_likelihood_ratio, 1), fit.p_value)
assert fit.preferred == "lognormal" and fit.p_value < 0.01

# %%
# Power-law data
# --------------
# The same test recognizes a true power law, and recovers its exponent.

power = csk.risk.synthetic_breach_sizes(2_000, "power law", alpha=2.0, seed=2026)
power_fit = csk.risk.breach_size_fit(power, xmin=1_000.0)
print(power_fit.preferred, round(power_fit.power_law_alpha, 3))
assert power_fit.preferred == "power law"
assert abs(power_fit.power_law_alpha - 2.0) < 0.1

fig, axes = plt.subplots(1, 2, figsize=(11, 3.5))
visualizers.plot_breach_sizes(sizes, fit, ax=axes[0])
axes[0].set_title("lognormal sample")
visualizers.plot_breach_sizes(power, power_fit, ax=axes[1])
axes[1].set_title("power-law sample")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Draw only 20 lognormal breaches. Which distribution does the test prefer,
# and is the preference significant? Try 30 and 40 breaches: when does the
# p-value drop below 0.01?
#
# A worked solution is in :doc:`/exercises/risk`.
