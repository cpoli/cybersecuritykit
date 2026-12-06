r"""
Return-into-libc (Solar Designer, 1997)
=======================================

A non-executable stack stops the fingerd and Aleph One attacks: the CPU
refuses to run the injected bytes. In his 1997 Bugtraq post "Getting around
non-executable stack (and fix)", Solar Designer showed that the attacker does
not need to inject code at all. The overflow overwrites the return address
with the address of libc's ``system``, then lays out the stack the way
``system`` expects to find its argument on entry:

.. math::

   \text{padding} \;\|\; \&\texttt{system} \;\|\; \text{fake return}
   \;\|\; \&\texttt{"/bin/sh"}.

Every byte the attacker sends is data. The toy libc has a ``system`` that
runs ``SHELL`` on its argument and a ``"/bin/sh"`` string of its own.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import plot_memory_map

sw = csk.software
wx = sw.Mitigations(wx=True)

# %%
# Injected code meets W^X
# -----------------------

injected = sw.fingerd_attack(wx)
print(injected.outcome, "-", injected.reason)
assert injected.mitigation == "wx"

# %%
# Returning into libc does not
# ----------------------------
# The return address now points into libc's text, which is executable.

libc = sw.toy_libc()
print(f"system at {libc.address('system'):#06x}, '/bin/sh' at {libc.address('binsh'):#06x}")
reused = sw.return_into_libc(wx)
print(reused.outcome, reused.shell_command)
assert reused.shell_command == b"/bin/sh" and reused.mitigation is None

# %%
# Where each attack returns
# -------------------------
# The injected code sits in the ``rw-`` stack; ``system`` sits in ``r-x`` libc.

regions = sw.memory_map(sw.fingerd_target(), wx)
ax = plot_memory_map(regions)
for address, label in [
    (sw.STACK_TOP - 6 - sw.FINGERD_BUFFER, "injected code"),
    (libc.address("system"), "system"),
]:
    ax.axvline(address, color="black", linestyle="--")
    ax.annotate(label, (address, 0.5), rotation=90, va="bottom", fontsize=8)
ax.set_title("Return-into-libc under W^X")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Which mitigation of :class:`~cybersecuritykit.software.core.base.Mitigations` stops
# :func:`~cybersecuritykit.software.systems.reuse.return_into_libc`, and at which instruction?
# Try each one alone.
#
# A worked solution is in :doc:`/exercises/software`.
