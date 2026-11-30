r"""
Shor's period finding (Shor, 1994)
==================================

Factoring :math:`N` reduces to finding the order :math:`r` of a base
:math:`a` modulo :math:`N`, the smallest :math:`r` with
:math:`a^r \equiv 1`. If :math:`r` is even and
:math:`a^{r/2} \not\equiv -1`, then :math:`\gcd(a^{r/2} \pm 1, N)` are
factors. Finding :math:`r` is the only hard step, and the only quantum one.

Peter Shor's algorithm puts a register of :math:`Q = 2^q` values in
superposition, computes :math:`a^x \bmod N` into a second register, and
applies the quantum Fourier transform to the first. Because :math:`a^x`
repeats every :math:`r` steps, the interference concentrates the outcome
:math:`y` near multiples of :math:`Q / r`:

.. math::

   \Pr[y] = \frac{1}{Q^2} \sum_{c} \Bigl| \sum_{x : a^x \equiv c}
   e^{2 \pi i x y / Q} \Bigr|^2, \qquad \frac{y}{Q} \approx \frac{k}{r}.

A classical computer then reads :math:`r` from :math:`y / Q` by continued
fractions. Factoring breaks RSA; the same idea solves discrete logarithms,
which breaks Diffie-Hellman and elliptic curves. Here the quantum state is
simulated exactly on a classical computer, which is only possible for tiny
:math:`N`.
"""

# %%
from fractions import Fraction

import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.pqc.visualizers import plot_shor_distribution

pqc = csk.pqc

# %%
# Factoring 15
# ------------
# By default the register has :math:`q = 2 \lceil \log_2 N \rceil` qubits, so
# :math:`Q \ge N^2`: here 8 qubits and :math:`Q = 256`. The base
# :math:`a = 7` has order 4 modulo 15 (7, 4, 13, 1), so :math:`Q / r = 64`
# exactly, and the outcome is one of four values with probability 1/4 each.

result = pqc.shor_factor(15, base=7, seed=1)
outcomes = [y for y, p in enumerate(result.distribution) if p > 1e-10]
print("qubits", result.qubits, "outcomes", outcomes)
assert result.qubits == 8 and outcomes == [0, 64, 128, 192]
assert abs(sum(result.distribution) - 1) < 1e-10

# %%
# Reading the period from a measurement
# -------------------------------------
# Each shot gives one :math:`y`. The fraction :math:`y / Q` with denominator
# at most :math:`N` is a guess :math:`k / r`. The first shot here lands on
# :math:`y = 0`, which says nothing (:math:`k = 0`), so a second shot is
# taken: :math:`192 / 256 = 3 / 4` gives :math:`r = 4`.

for y in result.measurements:
    print(y, "/", 2**result.qubits, "=", Fraction(y, 2**result.qubits).limit_denominator(15))
assert result.measurements == (0, 192)

# %%
# Then the classical step: :math:`7^2 = 49 \equiv 4`, and
# :math:`\gcd(4 - 1, 15) = 3`, :math:`\gcd(4 + 1, 15) = 5`.

print("period", result.period, "factors", result.factors)
assert result.period == 4 and result.factors == (3, 5)
assert pow(7, 2, 15) == 4

# %%
# Factoring 21: when the peaks blur
# ---------------------------------
# With :math:`N = 21` the register has 10 qubits, :math:`Q = 1024`, and the
# base 2 has order 6 (2, 4, 8, 16, 11, 1). Six does not divide 1024, so the
# peaks sit between integers and spread over their neighbours. Continued
# fractions do the rounding: the shot :math:`y = 853` gives
# :math:`853 / 1024 \approx 0.833 \approx 5 / 6`, so :math:`r = 6`. Then
# :math:`2^3 = 8`, and :math:`\gcd(7, 21) = 7`, :math:`\gcd(9, 21) = 3`.

other = pqc.shor_factor(21, base=2, seed=1)
for y in other.measurements:
    print(y, "/", 2**other.qubits, "=", Fraction(y, 2**other.qubits).limit_denominator(21))
print("period", other.period, "factors", other.factors)
assert other.qubits == 10 and other.measurements == (0, 853)
assert Fraction(853, 1024).limit_denominator(21) == Fraction(5, 6)
assert other.period == 6 and other.factors == (3, 7)

# %%
# The two distributions side by side: four sharp peaks for 15, six blurred
# ones for 21. The triangles mark the shots taken.

fig, axes = plt.subplots(1, 2, figsize=(10, 4))
for ax, res in zip(axes, [result, other], strict=True):
    plot_shor_distribution(res, ax=ax)
    ax.plot(
        res.measurements,
        [res.distribution[y] for y in res.measurements],
        "v",
        color="tab:red",
        markersize=9,
    )
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run ``shor_factor(15, base=14)``: it finds period 2 but returns no
# factors. Explain why from :math:`14 \equiv -1 \pmod{15}`, and count the
# bases modulo 15 for which the classical post-processing succeeds.
#
# A worked solution is in :doc:`/exercises/pqc`.
