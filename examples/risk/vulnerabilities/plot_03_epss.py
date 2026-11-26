r"""
Exploit prediction (EPSS, Jacobs et al., 2019)
==============================================

Jay Jacobs, Sasha Romanosky and colleagues showed that patching by CVSS
severity wastes effort: most high-severity vulnerabilities are never exploited
in the wild. Their Exploit Prediction Scoring System fits a logistic
regression on features such as published exploit code and ranks by the
predicted probability of exploitation, measured by coverage (exploited bugs
caught) and efficiency (patches that mattered).

Fit EPSS on 2,000 synthetic vulnerabilities and compare it with the rule
"patch everything with CVSS 7 or above".
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# The synthetic wild
# ------------------
# Exploitation depends mostly on public exploit code; CVSS is weakly predictive.

vulnerabilities = csk.risk.synthetic_vulnerabilities(2_000, seed=2026)
exploited = sum(v.exploited for v in vulnerabilities)
print(exploited, "of", len(vulnerabilities), "exploited")
assert 0.02 < exploited / len(vulnerabilities) < 0.2

# %%
# Fitting the model
# -----------------

result = csk.risk.epss(vulnerabilities, threshold=0.1, iterations=2_000)
print({k: round(w, 2) for k, w in result.weights.items()})
assert result.weights["exploit code"] > result.weights["cvss"] > 0

# %%
# Coverage and efficiency
# -----------------------
# At the same or better coverage, EPSS flags far fewer vulnerabilities that are
# never exploited.

print(round(result.coverage, 2), round(result.efficiency, 2))
print(round(result.cvss_coverage, 2), round(result.cvss_efficiency, 2))
assert result.coverage > result.cvss_coverage
assert result.efficiency > 3 * result.cvss_efficiency

ax = visualizers.plot_coverage_efficiency(result)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise the EPSS threshold from 0.1 to 0.3. How do coverage and efficiency
# trade against each other?
#
# A worked solution is in :doc:`/exercises/risk`.
