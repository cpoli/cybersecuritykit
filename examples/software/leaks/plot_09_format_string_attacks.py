r"""
Format-string attacks (Newsham, 2000)
=====================================

In 1999-2000 a run of advisories for ``wu-ftpd`` and ``rpc.statd`` showed that
``printf(buf)`` with user input as the format is a memory-corruption bug.
``printf`` takes its arguments from the stack, so ``%x`` reads the caller's
frame (canaries and return addresses included), and ``%n`` writes the number
of characters printed so far through a pointer argument. With positional
arguments ``%N$`` the attacker reads any slot and writes through a pointer
they planted in the buffer itself:

.. math::

   \texttt{\%}N\texttt{\$n}:\quad
   \mathrm{mem}[\mathrm{stack}[N]] \leftarrow \text{characters printed}.

Tim Newsham's Guardent paper and scut's 2001 team teso guide set out the
technique. The toy ``PRINTF`` supports ``%x``, ``%s``, ``%n``, widths and
``%N$``.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software
hardened = sw.Mitigations(canary=True, wx=True, aslr_bits=8)
seed = 2000

# %%
# Reading the stack
# -----------------
# Slot 1 is the buffer, :data:`~cybersecuritykit.software.systems.format_string.CANARY_SLOT` the
# canary, the next slot the return address into libc.

target = sw.format_string_target()
print(sw.run(target, b"%x.%x.%x").output)
slots = list(range(1, sw.CANARY_SLOT + 2))
words = [sw.format_string_leak(n, hardened, seed) for n in slots]
layout = sw.run(target, b"", hardened, seed).layout
canary, return_address = words[-2], words[-1]
print(f"leaked canary {canary:#06x}, the run's canary {layout.canary:#06x}")
print(f"leaked return {return_address:#06x}, libc base {layout.libc_base:#06x}")
assert canary == layout.canary
assert return_address - layout.libc_base == sw.toy_libc().address("_start") + 5 - sw.LIBC_BASE

# %%
# Writing with ``%n``
# -------------------
# ``AB%4$n`` prints two characters and writes 2 through slot 4, where the
# request's own bytes 6-7 hold the address of ``admin``. No canary, W^X or
# ASLR stops a data-only write.

written = sw.format_string_write(hardened, seed)
print(written.outcome, written.shell_command)
assert written.shell_command == b"admin"
patched = sw.format_string_write(hardened, seed, patched=True)
print("patched:", patched.outcome, patched.output)
assert patched.shell_command is None

fig, ax = plt.subplots(figsize=(8, 3.5))
colors = ["tab:blue"] * (len(slots) - 2) + ["tab:red", "tab:orange"]
ax.bar(slots, words, color=colors)
ax.set_xlabel("stack slot N in %N$x")
ax.set_ylabel("word")
ax.set_title("A format string reads the frame: buffer, canary (red), return (orange)")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Use the leaked canary and return address to defeat canaries and ASLR at
# once: with both values known, which part of a return-into-libc request
# changes, and which stays the same?
#
# A worked solution is in :doc:`/exercises/software`.
