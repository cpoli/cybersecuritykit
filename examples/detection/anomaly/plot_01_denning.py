r"""
Denning's intrusion-detection model (1987)
==========================================

Dorothy Denning proposed detecting intrusions without knowing them in
advance: keep a statistical profile of each user's audit records and flag
sessions that fall outside it. Her mean-and-standard-deviation model calls
an observation :math:`x` abnormal when it lies outside
:math:`\bar{x} \pm d\,s`, a bound that by Chebyshev's inequality is crossed
by at most :math:`1/d^2` of normal sessions whatever their distribution.
James Anderson's 1980 report had already suggested that masqueraders, who
log in with a stolen password, show up as departures from the owner's
habits.

Build per-user profiles from ten days of toy audit records and check the
next ten days, where a masquerader takes over a few sessions.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

detection = csk.detection

# %%
# Twenty days of logins
# ---------------------
# Eight users, one session a day; from day 10, four sessions are a
# masquerader's.

log = detection.audit_log(8, 20, masquerades=4, attack_from=10, seed=1)
train = [r for r in log if r.day < 10]
test = [r for r in log if r.day >= 10]
assert not any(r.is_attack for r in train) and sum(r.is_attack for r in test) == 4
result = detection.denning_model(train, test, d=4.0)
assert len(result.profiles) == 8 * len(detection.AUDIT_METRICS)
print(f"d = {result.d}: TP {result.confusion.tp}, FP {result.confusion.fp}")
assert result.confusion.tp >= 3

# %%
# The cost of a tighter bound
# ---------------------------
# Lowering d catches more masqueraders and raises more false alarms; the
# Chebyshev bound 1/d^2 caps the false-alarm rate per metric.

ds = [1.0, 1.5, 2.0, 3.0, 4.0, 6.0]
runs = [detection.denning_model(train, test, d=d) for d in ds]
tprs = [r.confusion.tpr for r in runs]
fprs = [r.confusion.fpr for r in runs]
assert tprs == sorted(tprs, reverse=True) and fprs == sorted(fprs, reverse=True)
assert all(
    fpr <= min(1.0, len(detection.AUDIT_METRICS) / d**2) for fpr, d in zip(fprs, ds, strict=True)
)

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.plot(ds, tprs, "o-", color="#dc2626", label="masqueraders caught")
ax.plot(ds, fprs, "s-", color="#2563eb", label="normal sessions flagged")
ax.set(
    xlabel="d (standard deviations)",
    ylabel="rate",
    title="Denning's mean and standard deviation model",
)
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Restrict ``metrics`` to one audit metric at a time. Which metric alone
# catches the masqueraders with the fewest false alarms at d = 2, and why?
#
# A worked solution is in :doc:`/exercises/detection`.
