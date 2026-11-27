r"""
Control-flow integrity (Abadi, Budiu, Erlingsson and Ligatti, 2005)
===================================================================

Canaries, W^X and ASLR make attacks harder without saying what the program is
allowed to do. Control-flow integrity does: compute the program's
control-flow graph ahead of time and check every indirect transfer against
it at run time. An indirect jump from :math:`s` to :math:`t` is allowed only
if

.. math::

   (s, t) \in E_{\mathrm{CFG}}.

The toy VM checks returns against a shadow stack (exact) and indirect calls
against ``ENTRY`` labels (coarse: any function start is allowed), the
trade-off most deployed CFI makes.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software
M = sw.Mitigations

# %%
# ROP meets the shadow stack
# --------------------------
# The first gadget return does not match the return address that ``CALL``
# saved.

rop = sw.rop_attack(M(wx=True, cfi=True))
print(rop.outcome, "-", rop.reason)
assert rop.mitigation == "cfi"

# %%
# Coarse CFI on indirect calls
# ----------------------------
# Overwriting a function pointer with ``system`` passes: ``system`` begins with
# ``ENTRY``. Pointing it mid-function at ``shell_call`` does not.

to_system = sw.function_pointer_attack("system", M(cfi=True))
to_middle = sw.function_pointer_attack("shell_call", M(cfi=True))
print("system:    ", to_system.outcome, to_system.shell_command)
print("shell_call:", to_middle.outcome, "-", to_middle.reason)
assert to_system.shell_command == b"/bin/sh" and to_middle.mitigation == "cfi"

# %%
# Which defence stops which attack
# --------------------------------

attacks = {
    "fingerd": lambda m: sw.fingerd_attack(m),
    "return-into-libc": lambda m: sw.return_into_libc(m),
    "ROP": lambda m: sw.rop_attack(m),
    "fn ptr -> system": lambda m: sw.function_pointer_attack("system", m),
    "fn ptr -> mid": lambda m: sw.function_pointer_attack("shell_call", m),
}
defences = {"none": M(), "canary": M(canary=True), "W^X": M(wx=True), "CFI": M(cfi=True)}
grid = [
    [float(a(d).shell_command == b"/bin/sh") for d in defences.values()] for a in attacks.values()
]
for name, row in zip(attacks, grid, strict=True):
    print(f"{name:17}", row)
assert all(row[0] == 1.0 for row in grid) and grid[3][3] == 1.0
assert all(row[3] == 0.0 for i, row in enumerate(grid) if i != 3)

fig, ax = plt.subplots(figsize=(6, 4))
ax.imshow(grid, cmap="RdYlGn_r", vmin=0, vmax=1)
ax.set_xticks(range(len(defences)), list(defences))
ax.set_yticks(range(len(attacks)), list(attacks))
for i, row in enumerate(grid):
    for j, value in enumerate(row):
        ax.text(j, i, "shell" if value else "stopped", ha="center", va="center", fontsize=8)
ax.set_title("Attacks against single defences, with CFI")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A fine-grained CFI would allow ``handler`` to point only at functions with
# ``greet``'s type. Explain why that stops the call to ``system``, and why
# real deployments often settle for the coarse rule anyway.
#
# A worked solution is in :doc:`/exercises/software`.
