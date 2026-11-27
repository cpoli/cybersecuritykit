r"""
Meet-in-the-middle against double encryption (Merkle and Hellman, 1981)
=======================================================================

Encrypting twice with two independent keys looks like doubling the key, but
Ralph Merkle and Martin Hellman showed it does not. From a known pair,

.. math::

   C = E_{K_2}(E_{K_1}(P)) \iff E_{K_1}(P) = D_{K_2}(C),

so tabulate :math:`E_{K_1}(P)` for every :math:`K_1`, decrypt :math:`C` under
every :math:`K_2`, and match: :math:`2 \cdot 2^k` encryptions instead of
:math:`2^{2k}`. This is why Triple DES, not double DES, replaced DES. Recover
two 12-bit keys of the toy SPN.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# One known pair leaves many candidates
# -------------------------------------
# A 16-bit block and 24 bits of key leave about :math:`2^{24-16} = 256` key
# pairs consistent with one pair; each further pair divides that by
# :math:`2^{16}`.

k1, k2 = 0x2A7, 0x93C
plaintexts = [0x0000, 0xBEEF, 0x1234]
pairs = [(p, sym.double_encrypt(p, k1, k2)) for p in plaintexts]
counts = []
for n in (1, 2, 3):
    result = sym.meet_in_the_middle(pairs[:n], key_bits=12)
    counts.append(len(result.keys))
    assert (k1, k2) in result.keys
print("consistent key pairs:", counts)
assert counts[0] > 50 and counts[-1] == 1
print(f"work: {result.encryptions} encryptions against {1 << 24} for brute force")
assert result.encryptions == 2 * (1 << 12)

fig, ax = plt.subplots()
ax.bar(["1 pair", "2 pairs", "3 pairs"], counts, color="#2563eb")
ax.set_yscale("log")
ax.set_ylabel("key pairs consistent with the data")
ax.set_title("Meet-in-the-middle on double SPN encryption")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Triple encryption :math:`E_{K_3}(D_{K_2}(E_{K_1}(P)))` resists this attack
# only up to :math:`2^{2k}` work. Describe the meet-in-the-middle split that
# achieves it.
#
# A worked solution is in :doc:`/exercises/symmetric`.
