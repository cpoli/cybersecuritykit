r"""
StackGuard canaries (Cowan et al., 1998)
========================================

Crispin Cowan and colleagues made the compiler guard each return address.
The function prologue pushes a *canary* word between the locals and the
return address, and the epilogue checks it before returning. A linear
overflow that reaches the return address must first overwrite the canary,
and unless the attacker knows its value the check fails:

.. math::

   P(\text{guess}) = 2^{-w} \quad\text{for a random } w\text{-bit canary}.

The toy VM's ``CANARY`` pushes a 16-bit word drawn from the run's seed and
``CHECK`` aborts with "stack smashing detected" when it changed.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software
canary = sw.Mitigations(canary=True)

# %%
# The fingerd attack, guarded
# ---------------------------

guarded = sw.fingerd_attack(canary, seed=1998)
print(guarded.outcome, "-", guarded.reason)
print(f"canary word this run: {guarded.layout.canary:#06x}")
assert guarded.mitigation == "canary" and guarded.shell_command is None

# %%
# Every overflow over the return address fails
# --------------------------------------------
# Injected code, return-into-libc and ROP all pass through the canary slot.

attacks = {
    "fingerd": sw.fingerd_attack,
    "return-into-libc": sw.return_into_libc,
    "ROP": sw.rop_attack,
}
outcomes = {}
for name, attack in attacks.items():
    plain = attack(None, 1998).shell_command is not None
    stopped = [attack(canary, seed).mitigation == "canary" for seed in range(20)]
    outcomes[name] = (plain, sum(stopped) / len(stopped))
    print(f"{name:17} unguarded success: {plain}; stopped by the canary: {outcomes[name][1]:.0%}")
    assert plain and all(stopped)

# %%
# A different canary every boot
# -----------------------------
# The canary comes from the seed, like a value drawn at program start.

words = {sw.fingerd_attack(canary, seed).layout.canary for seed in range(50)}
print(f"{len(words)} distinct canaries in 50 runs")
assert len(words) > 40

fig, ax = plt.subplots()
names = list(outcomes)
ax.bar([i - 0.2 for i in range(len(names))], [float(outcomes[n][0]) for n in names], 0.4,
       label="no canary")  # fmt: skip
ax.bar([i + 0.2 for i in range(len(names))], [1 - outcomes[n][1] for n in names], 0.4,
       label="canary")  # fmt: skip
ax.set_xticks(range(len(names)), names)
ax.set_ylabel("success rate")
ax.set_ylim(0, 1.1)
ax.set_title("StackGuard canaries against stack overflows")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# StackGuard does not protect data that sits between the buffer and the
# canary. Which of the package's attacks never touch the canary slot, and so
# succeed with canaries on?
#
# A worked solution is in :doc:`/exercises/software`.
