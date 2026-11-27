r"""
Default passwords build a botnet (Mirai, 2016)
==============================================

Mirai needed no exploit. It tried a dictionary of 62 factory-default username
and password pairs against cameras and routers over Telnet, and enrolled every
device whose owner had never changed them. It peaked at about 600,000 bots, and
in October 2016 it took down the DNS provider Dyn. A few defaults covered most
devices, so a short dictionary went a long way. If defaults follow Zipf weights
:math:`w_k \propto 1/(k+1)` over :math:`M` credentials, a :math:`d`-entry
dictionary opens a fraction

.. math::

   g(d) = (1 - \text{changed}) \frac{H_d}{H_M}

of devices, where :math:`H_n` is the :math:`n`-th harmonic number. Credentials
here are integers; nothing is a password, a login or a device.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.malware.visualizers import plot_epidemic_curves

malware = csk.malware

# %%
# Short and long dictionaries
# ---------------------------
# 5000 devices with 1000 possible defaults, 40% of them changed by owners.


def harmonic(n):
    return sum(1 / k for k in range(1, n + 1))


runs = {d: malware.mirai_spread(5000, steps=60, dictionary=d, seed=1) for d in (5, 20, 62)}
for d, run in runs.items():
    predicted = 0.6 * harmonic(d) / harmonic(1000)
    print(
        f"{d:>2} entries: {run.guessable} guessable ({run.guessable / 5000:.3f}, "
        f"predicted {predicted:.3f}), {run.infected[-1]} infected"
    )
    assert abs(run.guessable / 5000 - predicted) < 0.03
    assert run.infected[-1] <= run.guessable

# %%
# Five entries already reach half
# -------------------------------
# A five-entry dictionary opens about half the devices that 62 entries open,
# and it opens them faster, because every guess comes from a common default.

assert runs[5].guessable > 0.45 * runs[62].guessable
assert runs[5].infected[20] > runs[62].infected[20]

ax = plot_epidemic_curves(
    {f"{d} entries": [i / 5000 for i in r.infected] for d, r in runs.items()},
    title="Mirai on 5000 toy devices",
    ylabel="fraction of devices enrolled",
)
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Raise ``changed`` from 0.4 to 0.9. How does the size of the botnet change,
# and how does the time it takes to enrol half of the guessable devices change?
#
# A worked solution is in :doc:`/exercises/malware`.
