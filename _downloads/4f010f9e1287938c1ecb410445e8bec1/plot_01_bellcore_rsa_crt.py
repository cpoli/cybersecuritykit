r"""
Boneh, DeMillo and Lipton's fault attack on RSA-CRT (1997)
==========================================================

RSA signers use the Chinese remainder theorem to run four times faster: they
sign modulo :math:`p` and modulo :math:`q` and recombine. Dan Boneh, Richard
DeMillo and Richard Lipton, at Bellcore, noticed that one fault in either
half breaks the key. A faulty signature :math:`s'` is still right modulo
:math:`p`, so :math:`s'^e - m` is a multiple of :math:`p` but not of
:math:`q`, and a greatest common divisor gives the factor.

Factor a toy 128-bit modulus from one faulty signature.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# A glitched signer
# -----------------
# One random bit flips in the mod-:math:`q` half of every signature.

keys = csk.protocols.rsa_keygen(128, seed=5)
sign = csk.sidechannel.faulty_crt_signer(keys.private, seed=1)
messages = list(range(1000, 1012))
signatures = [sign(m) for m in messages]
n, e = keys.public.n, keys.public.e
assert all(pow(s, e, n) != m for s, m in zip(signatures, messages, strict=True))

# %%
# One signature is enough
# -----------------------

result = csk.sidechannel.bdl_fault_attack(keys.public, messages[0], signatures[0])
print(f"factor {result.factor} found from {result.queries} faulty signature")
assert result.success and result.factor in (keys.private.p, keys.private.q)

residue_p = [(pow(s, e, n) - m) % keys.private.p for s, m in zip(signatures, messages, strict=True)]
residue_q = [(pow(s, e, n) - m) % keys.private.q for s, m in zip(signatures, messages, strict=True)]
assert set(residue_p) == {0}

fig, ax = plt.subplots(figsize=(7, 3.5))
ax.plot(messages, [r / keys.private.q for r in residue_q], "o", label="mod q (scaled)")
ax.plot(messages, residue_p, "s", label="mod p")
ax.set_xlabel("message")
ax.set_ylabel(r"$s'^e - m$")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The usual countermeasure is to verify each signature before releasing it.
# Write a signer that does so and show that the attack now returns
# ``success=False``.
#
# A worked solution is in :doc:`/exercises/sidechannel`.
