r"""
Return-oriented programming (Shacham, 2007)
===========================================

Return-into-libc calls whole functions. Hovav Shacham's "The Geometry of
Innocent Flesh on the Bone" went further: libc is full of short instruction
sequences that end in ``ret``, some of them never intended by the compiler
because they start in the middle of another instruction. Each such *gadget*
does a little work and returns to the next address on the stack, so a stack
of gadget addresses is a program:

.. math::

   \mathit{sp} \to g_1, \; v_1, \; v_2, \; g_2, \; g_3, \; \dots

The toy chain loads two constants, adds them to form the address of
``"/bin/sh"``, and returns onto the ``SHELL`` inside ``system``.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software
libc = sw.toy_libc()

# %%
# Gadgets in the toy libc
# -----------------------
# Decoding from every byte offset finds sequences that end in ``RET``.

gadgets = sw.find_gadgets(libc)
for gadget in gadgets:
    print(f"{gadget.address:#06x}  {gadget.text}")
assert any(g.text == "POP r1; POP r0; RET" for g in gadgets)
assert any(g.text == "ADD r0, r1; RET" for g in gadgets)

# %%
# The chain
# ---------
# Five words: ``pop_pop_ret``, two constants, ``add_ret`` and ``shell_call``.

chain = sw.rop_chain()
words = [int.from_bytes(chain[i : i + 2], "little") for i in range(0, len(chain), 2)]
print([f"{w:#06x}" for w in words])
assert words[1] + words[2] == libc.address("binsh")

# %%
# It runs under W^X
# -----------------

result = sw.rop_attack(sw.Mitigations(wx=True))
print(result.outcome, result.shell_command)
assert result.shell_command == b"/bin/sh"

fig, ax = plt.subplots(figsize=(8, 3))
ax.scatter([g.address for g in gadgets], range(len(gadgets)), marker="s")
for i, gadget in enumerate(gadgets):
    ax.annotate(gadget.text, (gadget.address, i), xytext=(6, -3), textcoords="offset points")
for w in (words[0], words[3], words[4]):
    ax.axvline(w, color="grey", linestyle=":")
ax.set_yticks([])
ax.set_xlabel("address in the toy libc")
ax.set_title("ROP gadgets in the toy libc (dotted: used by the chain)")
ax.set_xlim(libc.text_base, libc.text_base + len(libc.text) + 8)
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Build a different chain that reaches ``SHELL`` with ``"/bin/sh"`` using only
# ``POP r0; RET`` and ``shell_call``, and test it against the toy fingerd.
#
# A worked solution is in :doc:`/exercises/software`.
