r"""
The rational rejection of security advice (Herley, 2009)
========================================================

Cormac Herley pointed out that security advice costs every user a little time
every day, while the losses it prevents fall on few users. Valuing an hour at
twice the US minimum wage, one minute a day from 180 million online adults
costs about 16 billion dollars a year, more than the direct losses most advice
prevents. Ignoring the advice is then the rational choice.

Price a piece of advice that saves a toy 200 million dollars a year.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

# %%
# Herley's arithmetic
# -------------------

advice = csk.risk.security_advice_value(
    users=180e6, minutes_per_day=1, hourly_value=2 * 7.25, annual_loss_avoided=200e6
)
print(f"{advice.user_cost:,.0f}", round(advice.ratio, 1))
assert 15e9 < advice.user_cost < 17e9  # About 16 billion a year.
assert not advice.worthwhile

# %%
# The break-even time
# -------------------
# To pay for itself the advice may cost each user under a second a day.

seconds = 60 * advice.break_even_minutes
print(round(seconds, 2), "seconds a day")
assert seconds < 1
quick = csk.risk.security_advice_value(180e6, advice.break_even_minutes / 2, 14.5, 200e6)
assert quick.worthwhile

minutes = [0.25, 0.5, 1, 2, 5]
costs = [csk.risk.security_advice_value(180e6, m, 14.5, 200e6).user_cost for m in minutes]
fig, ax = plt.subplots(figsize=(6, 3.5))
ax.plot(minutes, costs, marker="o", label="users' time")
ax.axhline(200e6, color="#c44e52", linestyle="--", label="losses avoided")
ax.set_xlabel("minutes per user per day")
ax.set_ylabel("dollars a year")
ax.set_yscale("log")
ax.legend()
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The same advice is given only to the 2 million users of one toy bank, and
# saves them 50 million dollars a year. How many minutes a day can it cost
# before it stops being worthwhile?
#
# A worked solution is in :doc:`/exercises/risk`.
