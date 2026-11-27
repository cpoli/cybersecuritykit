r"""
Miller's random fuzzing (Miller, Fredriksen and So, 1990)
=========================================================

On a stormy night in 1988 a noisy dial-up line fed Barton Miller's Unix
utilities garbage, and many of them crashed. His class then built ``fuzz``, a
generator of random characters, and crashed or hung about a quarter of the
Unix utilities they tried. Random testing needs no model of the program; it
finds a bug with probability

.. math::

   P(\text{crash within } N \text{ inputs}) = 1 - (1 - p)^N,

where :math:`p` is the fraction of inputs that trigger it. A long unchecked
line, the fingerd bug, has a large :math:`p`; a crash behind a magic value has
a tiny one.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software

# %%
# Random lines against an unchecked ``gets``
# ------------------------------------------
# The toy fingerd reads a line into a 32-byte buffer with ``GETS``. Random
# inputs of up to 100 bytes crash it often.

result = sw.random_fuzz(sw.fingerd_target(), trials=100, max_length=100, seed=1)
print(f"{result.crashes} crashes in {result.executions} runs; first at run {result.first_crash_at}")
assert result.crashes > 0 and result.first_crash is not None
assert len(result.first_crash) > sw.FINGERD_BUFFER

# %%
# Only long lines crash
# ---------------------
# The crash rate is zero until inputs can be longer than the buffer and its
# frame, then grows with the longest input length.

lengths = [8, 16, 24, 32, 40, 48, 64, 80, 100]
rates = []
for length in lengths:
    run = sw.random_fuzz(sw.fingerd_target(), trials=100, max_length=length, seed=1)
    rates.append(run.crashes / run.executions)
print([round(r, 2) for r in rates])
assert rates[0] == rates[3] == 0 and rates[-1] > 0.5

# %%
# A crash behind a magic value
# ----------------------------
# A parser that crashes only on inputs starting with ``CSK!`` is out of reach:
# :math:`p = 256^{-4}`, and a thousand random inputs find nothing.

magic = sw.random_fuzz(sw.magic_target(b"CSK!"), trials=1000, max_length=8, seed=1)
print(f"magic parser: {magic.crashes} crashes in {magic.executions} runs")
assert magic.crashes == 0

fig, ax = plt.subplots()
ax.plot(lengths, rates, "o-")
ax.axvline(sw.FINGERD_BUFFER, color="grey", linestyle=":", label="buffer size")
ax.set_xlabel("longest random input (bytes)")
ax.set_ylabel("crash rate")
ax.set_title("Miller's fuzz against the toy fingerd")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Estimate :math:`p` for the toy fingerd when inputs have uniform length in
# ``1..100``, and compare it with the observed crash rate. How many random
# inputs give a 99% chance of at least one crash?
#
# A worked solution is in :doc:`/exercises/software`.
