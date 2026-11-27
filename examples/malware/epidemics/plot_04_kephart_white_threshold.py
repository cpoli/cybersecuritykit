r"""
The epidemic threshold (Kephart and White, 1991)
================================================

Jeffrey Kephart and Steve White at IBM borrowed the SIS model from
epidemiology to explain why so few viruses became widespread. A host infects
each of its :math:`k` contacts at rate :math:`\beta` and is cleaned at rate
:math:`\delta`. On a homogeneous graph the infected fraction settles at

.. math::

   i^* = 1 - \frac{\delta}{\beta k} \quad \text{if } \beta k > \delta,
   \qquad i^* = 0 \text{ otherwise}.

Below the threshold :math:`\beta k = \delta` a virus dies out; above it, it
becomes endemic. Cleaning machines faster raises the bar every virus must clear.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves

malware = csk.malware

# %%
# A random contact graph
# ----------------------
# A thousand hosts with eight contacts each on average. With cleaning rate
# :math:`\delta = 0.2` the threshold is :math:`\beta = 0.025`.

graph = malware.erdos_renyi_graph(1000, 8, seed=1)
delta = 0.2
print("threshold beta:", delta / 8)

# %%
# Below and above the threshold
# -----------------------------
# At :math:`\beta = 0.01` the virus dies out. At :math:`\beta = 0.05` it
# settles close to the predicted :math:`i^* = 0.5`.

curves = {}
for beta in (0.01, 0.05, 0.1):
    run = malware.sis_on_graph(graph, beta, delta, steps=200, initial=20, seed=1)
    tail = sum(run.fractions[-50:]) / 50
    predicted = malware.kephart_white_equilibrium(beta, delta, 8)
    print(f"beta = {beta}: simulated {tail:.3f}, predicted {predicted:.3f}")
    curves[f"beta = {beta}"] = run.fractions
assert curves["beta = 0.01"][-1] == 0.0
tail = sum(curves["beta = 0.05"][-50:]) / 50
assert abs(tail - malware.kephart_white_equilibrium(0.05, delta, 8)) < 0.1

ax = plot_epidemic_curves(curves, title="SIS on a random graph, delta = 0.2")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Keep :math:`\beta = 0.05` and raise the cleaning rate :math:`\delta`. At what
# value does the virus die out, and does the simulation agree with
# :math:`\beta k = \delta`?
#
# A worked solution is in :doc:`/exercises/malware`.
