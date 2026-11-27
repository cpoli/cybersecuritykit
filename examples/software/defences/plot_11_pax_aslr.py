r"""
PaX address-space layout randomization (PaX Team, 2001)
=======================================================

Return-into-libc needs the address of ``system``. The PaX project's ASLR
loads libraries and the stack at a random offset each time a process starts,
so the attacker must guess. Shacham et al. (2004) showed how little 16 bits of
32-bit randomization buy against a forking server: every child inherits the
same layout, so the attacker tries the :math:`2^b` offsets in turn,

.. math::

   \mathbb{E}[\text{attempts}] = \frac{2^b + 1}{2},

against :math:`2^b` when every attempt meets a fresh layout. The toy VM
slides libc and the stack in steps of 16 bytes, with :math:`b \le 8`.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import plot_aslr_attempts

sw = csk.software

# %%
# A guess against a randomized libc
# ---------------------------------
# W^X forces return-into-libc; ASLR moves libc. The fixed guess now misses.

hardened = sw.Mitigations(wx=True, aslr_bits=8)
missed = sw.return_into_libc(hardened, seed=2001)
print(missed.outcome, "-", missed.reason)
print(f"libc base this run: {missed.layout.libc_base:#06x}")
assert missed.shell_command is None

# %%
# Brute force against a fork server
# ---------------------------------
# The same layout every time: one attempt per offset at most.

results = [sw.aslr_brute_force(bits, seed=7) for bits in range(0, 9, 2)]
for r in results:
    print(f"{r.bits} bits: {r.attempts} attempts, libc at {r.libc_base:#06x}")
    assert r.success and r.attempts <= 2**r.bits

# %%
# The average over many targets
# -----------------------------

bits = 6
fork = [sw.aslr_brute_force(bits, seed=s).attempts for s in range(60)]
fresh = [sw.aslr_brute_force(bits, seed=s, rerandomize=True).attempts for s in range(60)]
mean_fork, mean_fresh = sum(fork) / len(fork), sum(fresh) / len(fresh)
print(f"{bits} bits: fork server {mean_fork:.1f}, rerandomizing {mean_fresh:.1f} attempts")
print(f"expected {sw.expected_attempts(bits):.1f} and {sw.expected_attempts(bits, True):.1f}")
assert abs(mean_fork - sw.expected_attempts(bits)) < 8
assert mean_fresh > mean_fork

ax = plot_aslr_attempts(results)
ax.set_title("Brute-forcing PaX ASLR on a fork server")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Shacham et al. used 16 bits of randomization and about 200 attempts per
# second. How long did a brute force take on average? How many bits would
# push the expected time past a year?
#
# A worked solution is in :doc:`/exercises/software`.
