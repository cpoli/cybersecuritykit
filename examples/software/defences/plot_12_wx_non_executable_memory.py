r"""
W^X: write or execute, never both (OpenBSD 3.3, 2003)
=====================================================

The 1988 and 1996 attacks run code from the stack, which only works because
the stack is executable. OpenBSD 3.3 made W^X the default: a page may be
writable or executable but not both, so injected bytes can be written but
never run. With the NX bit that AMD and Intel added in 2003-2004 the check
became cheap on every page. As a permission rule,

.. math::

   \forall\,\text{page}:\; \neg(\mathrm{W} \wedge \mathrm{X}).

PaX's PAGEEXEC (2000) had done the same on Linux. The toy VM's ``wx``
mitigation maps code ``r-x`` and data and stack ``rw-``.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import plot_memory_map

sw = csk.software
daemon = sw.fingerd_target()

# %%
# The permission maps
# -------------------

before = sw.memory_map(daemon)
after = sw.memory_map(daemon, sw.Mitigations(wx=True))
for old, new in zip(before, after, strict=True):
    print(f"{old.name:6} {old.permissions} -> {new.permissions}")
assert all(r.permissions == "rwx" for r in before)
assert not any("w" in r.permissions and "x" in r.permissions for r in after)

# %%
# Injected code stops at the first instruction
# --------------------------------------------

attack = sw.fingerd_attack(sw.Mitigations(wx=True))
print(attack.outcome, "-", attack.reason)
assert attack.mitigation == "wx"
assert sw.fingerd_attack().shell_command == b"/bin/sh"

fig, (top, bottom) = plt.subplots(2, 1, figsize=(8, 4.5), sharex=True)
plot_memory_map(before, ax=top)
top.set_title("Without W^X")
plot_memory_map(after, ax=bottom)
bottom.set_title("With W^X")
fig.suptitle("W^X on the toy VM")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# W^X stops code injection but not code reuse. Show this with
# :func:`~cybersecuritykit.software.systems.reuse.rop_attack`, and explain why a JIT compiler
# that writes and then runs code clashes with W^X.
#
# A worked solution is in :doc:`/exercises/software`.
