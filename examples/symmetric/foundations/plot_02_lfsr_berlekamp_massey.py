r"""
Shift-register synthesis (Berlekamp and Massey, 1969)
=====================================================

Linear feedback shift registers are cheap keystream generators: a register of
length :math:`L` with connection polynomial
:math:`C(x) = 1 + c_1 x + \dots + c_L x^L` outputs

.. math::

   s_n = c_1 s_{n-1} \oplus \dots \oplus c_L s_{n-L}.

James Massey turned Berlekamp's BCH decoder into an algorithm that finds the
shortest register producing any given sequence from :math:`2L` of its bits. A
keystream with linear complexity :math:`L` is therefore broken by :math:`2L`
bits of known plaintext. Recover a register from its output, then compare the
complexity profile with that of random bits.
"""

# %%
import random

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.symmetric.visualizers import plot_linear_complexity

sym = csk.symmetric

# %%
# A 16-stage register
# -------------------
# The taps :math:`c_{11}, c_{13}, c_{14}, c_{16}` give a sequence of period
# :math:`2^{16} - 1`, yet 32 output bits are enough to rebuild the register.

taps = [1 if i in (11, 13, 14, 16) else 0 for i in range(1, 17)]
rng = random.Random(2026)
state = [1] + [rng.randrange(2) for _ in range(15)]
stream = sym.lfsr_sequence(taps, state, 200)
result = sym.berlekamp_massey(stream[:32])
print(result.linear_complexity, result.connection)
assert result.linear_complexity == 16
assert list(result.connection[1:]) == taps
assert sym.lfsr_sequence(result.connection[1:], stream[:16], 200) == stream

# %%
# Profiles
# --------
# The profile :math:`L(n)` of the register stops at 16; for random bits it
# follows :math:`n/2`, which is what a good keystream generator must imitate.

noise = [rng.randrange(2) for _ in range(200)]
random_result = sym.berlekamp_massey(noise)
assert abs(random_result.linear_complexity - 100) <= 3

fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
plot_linear_complexity(sym.berlekamp_massey(stream), ax=axes[0])
plot_linear_complexity(random_result, ax=axes[1])
axes[0].set_title("16-stage LFSR: L = 16")
axes[1].set_title(f"random bits: L = {random_result.linear_complexity}")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Combine two registers of lengths 5 and 7 by XOR. Predict the linear
# complexity of the sum, and confirm it with ``berlekamp_massey``.
#
# A worked solution is in :doc:`/exercises/symmetric`.
