r"""
DART's directed automated random testing (Godefroid, Klarlund and Sen, 2005)
============================================================================

King's symbolic execution stalled on what solvers could not handle. DART
combined it with concrete runs: execute the program on a random input, record
the path condition, negate its last undecided branch, solve for a new input
and run again. Concrete values stand in for whatever the solver cannot model,
and each run explores a new path:

.. math::

   \mathrm{pc}' = c_1 \wedge \dots \wedge c_{j-1} \wedge \neg c_j.

DART's first example aborts only when :math:`x \neq y` and :math:`2x = x + 10`,
about one random input in 260.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software

# %%
# Two runs to the crash
# ---------------------
# The random first input takes the ``exit`` path; negating ``in[0] - 10 != 0``
# gives ``in[0] = 10``, which aborts.

result = sw.concolic_test(sw.dart_target(), 2, seed=2005)
for data, path in zip(result.inputs, result.paths, strict=True):
    print(list(data), path)
print("crash:", list(result.crash))
assert result.crash is not None and result.crash[0] == 10 and result.crash[1] != 10
assert len(result.inputs) <= 3

# %%
# Random testing on the same program
# ----------------------------------
# Random two-byte inputs crash once in about 256 runs on average.

seeds = range(30)
random_runs = []
dart_runs = []
for seed in seeds:
    fuzz = sw.random_fuzz(sw.dart_target(), trials=5000, max_length=2, seed=seed)
    assert fuzz.first_crash_at is not None
    random_runs.append(fuzz.first_crash_at)
    dart_runs.append(len(sw.concolic_test(sw.dart_target(), 2, seed=seed).inputs))
mean = sum(random_runs) / len(random_runs)
print(f"random: mean {mean:.0f} runs to crash; DART: at most {max(dart_runs)}")
assert max(dart_runs) <= 3 and mean > 50

fig, ax = plt.subplots()
ax.semilogy(list(seeds), random_runs, "o", label="random testing")
ax.semilogy(list(seeds), dart_runs, "s", label="DART")
ax.set_xlabel("seed")
ax.set_ylabel("runs to the first crash")
ax.set_title("DART against random testing on h(x, y)")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Run :func:`~cybersecuritykit.software.systems.symbolic.concolic_test` on
# :func:`~cybersecuritykit.software.systems.fuzzing.magic_target` with magic ``b"CSK!"`` and
# count its runs. Why does it need exactly one run per magic byte plus one?
#
# A worked solution is in :doc:`/exercises/software`.
