r"""
Hellman's time-memory trade-off (Hellman, 1980)
===============================================

Martin Hellman showed how to break a cipher on a fixed plaintext :math:`P_0`
faster than exhaustive search after one precomputation. Define
:math:`f(K) = E_K(P_0)`, reduced to a key, and walk chains
:math:`K_0 \to f(K_0) \to \dots \to f^t(K_0)`, storing only start and end
points. Given :math:`C = E_K(P_0)`, iterate :math:`f` from :math:`C` until an
end point appears, then rebuild that chain from its start. With :math:`m`
chains of length :math:`t` in each of :math:`t` tables,

.. math::

   N = m t^2, \qquad T = t^2, \qquad M = m t, \qquad T M^2 = N^2 .

Build tables for 12-bit keys of the toy SPN and recover keys from single
ciphertexts.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sym = csk.symmetric

# %%
# The offline phase
# -----------------
# Sixteen tables of 16 chains of length 16 cover :math:`16^3 = 4096 = 2^{12}`
# keys in principle; chains merge, so the real coverage is lower.


def encrypt_p0(key, plaintext):
    return sym.spn_encrypt(plaintext, sym.spn_key_schedule(key))


tables = sym.hellman_tables(key_bits=12, chains=16, chain_length=16, tables=16, seed=2026)
stored = sum(len(t) for t in tables.tables)
print(f"stored {stored} chain end points; coverage {tables.coverage:.2f}")
assert stored <= 256 and 0.3 < tables.coverage <= 1

# %%
# The online phase
# ----------------
# Each found key reproduces the ciphertext, and the work is far below the
# :math:`2^{12}` encryptions of exhaustive search.

keys = range(0, 1 << 12, 41)
found, work, alarms = 0, [], 0
for key in keys:
    result = sym.hellman_attack(tables, encrypt_p0(key, tables.plaintext))
    alarms += result.false_alarms
    if result.key is not None:
        found += 1
        work.append(result.encryptions)
        assert encrypt_p0(result.key, tables.plaintext) == encrypt_p0(key, tables.plaintext)
rate = found / len(keys)
print(
    f"found {found} of {len(keys)} keys; mean work {sum(work) / len(work):.0f}; "
    f"false alarms {alarms}"
)
assert rate > 0.3 and max(work) < 1 << 12

fig, ax = plt.subplots()
ax.hist(work, bins=20, color="#2563eb")
ax.axvline(1 << 12, ls="--", color="#94a3b8", label="exhaustive search: 4096")
ax.set_xlabel("encryptions in the online phase")
ax.set_ylabel("keys found")
ax.set_title(f"Hellman tables: {rate:.0%} of keys found")
ax.legend()
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Double the number of tables while keeping the chains fixed. How do the
# coverage, the memory and the online work change? Compare with
# :math:`T M^2 = N^2`.
#
# A worked solution is in :doc:`/exercises/symmetric`.
