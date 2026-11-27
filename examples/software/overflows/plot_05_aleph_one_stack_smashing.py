r"""
Aleph One's stack smashing (Aleph One, 1996)
============================================

"Smashing the Stack for Fun and Profit", in Phrack 49, turned the fingerd
trick into a recipe. The attacker cannot know the buffer's address exactly:
environment variables and arguments shift the stack by an unknown
:math:`d` bytes. So the payload starts with a *NOP sled* of :math:`s`
no-operation bytes and returns to the guessed address; any landing point in
the sled slides into the shellcode. With :math:`d` uniform on
:math:`0 \dots J`,

.. math::

   P(\text{success}) = \frac{\min(s, J) + 1}{J + 1}.

The toy shellcode finds its own ``"/bin/sh"`` string relative to the stack
pointer, as Aleph One's ``jmp``/``call`` trick does.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import plot_smash_success

sw = csk.software

# %%
# One environment size, one sled
# ------------------------------

single = sw.stack_smash(sled_length=16, jitter=32, trials=200, seed=1996)
print(f"sled 16: {single.success_rate:.3f} observed, {single.expected_rate:.3f} expected")
assert abs(single.success_rate - single.expected_rate) < 0.1

# %%
# Longer sleds, more landings
# ---------------------------
# A sled as long as the jitter makes the guess always land.

sleds = [0, 4, 8, 12, 16, 24, 32, 40]
results = [sw.stack_smash(sled_length=s, jitter=32, trials=200, seed=1996) for s in sleds]
for r in results:
    print(f"sled {r.sled_length:2}: {r.success_rate:.3f} (expected {r.expected_rate:.3f})")
assert results[0].success_rate < 0.1
assert results[-2].success_rate == results[-1].success_rate == 1.0

ax = plot_smash_success(results)
ax.set_title("Aleph One's NOP sled against an unknown stack shift")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The toy buffer holds 64 bytes and the shellcode with its string takes 19.
# What is the longest possible sled, and what jitter can it absorb with
# certainty? Check with :func:`~cybersecuritykit.software.systems.overflow.stack_smash`.
#
# A worked solution is in :doc:`/exercises/software`.
