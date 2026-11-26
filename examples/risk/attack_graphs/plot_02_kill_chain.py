r"""
The intrusion kill chain (Hutchins, Cloppert and Amin, 2011)
============================================================

Hutchins, Cloppert and Amin of Lockheed Martin observed that an intrusion
must complete seven phases in order, from reconnaissance to actions on
objectives, and that the defender wins by breaking any one of them. Detections
at several phases multiply the attacker's chance of failure: defence in depth
in numbers.

Simulate 5,000 attempts against detections at delivery, exploitation and
command and control.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.risk import visualizers

# %%
# Three layers of detection
# -------------------------
# Success needs every layer to miss: (1 - 0.6)(1 - 0.3)(1 - 0.5) = 0.14.

detection = {"delivery": 0.6, "exploitation": 0.3, "command and control": 0.5}
result = csk.risk.kill_chain(detection, attempts=5_000, seed=2026)
print(result.successes, result.success_rate, result.analytic_success)
assert abs(result.analytic_success - 0.14) < 1e-12
assert abs(result.success_rate - result.analytic_success) < 0.02
assert result.stopped["reconnaissance"] == 0  # No detection there.

# %%
# Earlier is better, but every layer counts
# -----------------------------------------
# Most attempts are stopped at delivery, the first layer they meet.

assert max(result.stopped, key=result.stopped.__getitem__) == "delivery"
single = csk.risk.kill_chain({"delivery": 0.6}, attempts=5_000, seed=2026)
assert single.success_rate > 2 * result.success_rate

ax = visualizers.plot_kill_chain(result)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The budget buys one more detector with probability 0.4. Does it matter which
# phase it watches? Compare putting it at installation with raising the
# delivery detector to 1 - (1 - 0.6)(1 - 0.4).
#
# A worked solution is in :doc:`/exercises/risk`.
