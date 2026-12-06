r"""
Time-based one-time passwords and clock drift (TOTP, RFC 6238, 2011)
====================================================================

RFC 6238 replaces HOTP's counter with the number of time steps since
:math:`T_0`,

.. math::

   \mathrm{TOTP}(K, t) = \mathrm{HOTP}\big(K, \lfloor (t - T_0) / X \rfloor\big),

with :math:`X = 30` seconds by default, so token and server stay in step
without pressing a button. They stay in step only as long as their clocks
agree. Reproduce the RFC's test vectors, then simulate a token whose clock
gains time every day, with and without the resynchronization the RFC
recommends.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_totp_drift

auth = csk.auth

# %%
# RFC 6238 test vectors
# ---------------------
# Appendix B gives eight-digit codes for each hash at six times, with a key of
# the ASCII digits repeated to the hash's block of 20, 32 or 64 bytes.

seed = b"12345678901234567890"
keys = {"sha1": seed, "sha256": (seed * 2)[:32], "sha512": (seed * 4)[:64]}
vectors = {
    59: ("94287082", "46119246", "90693936"),
    1111111109: ("07081804", "68084774", "25091201"),
    1111111111: ("14050471", "67062674", "99943326"),
    1234567890: ("89005924", "91819424", "93441116"),
    2000000000: ("69279037", "90698825", "38618901"),
    20000000000: ("65353130", "77737706", "47863826"),
}
for time, expected in vectors.items():
    codes = tuple(auth.totp(keys[a], time, digits=8, algorithm=a) for a in auth.OTP_ALGORITHMS)
    print(time, codes)
    assert codes == expected

# %%
# A window either side
# --------------------
# A code typed a few seconds late belongs to the previous step. The verifier
# accepts one step either side and reports which one matched.

key = b"shared token key"
assert auth.totp_verify(key, auth.totp(key, 1_000_000), 1_000_000 + 30) == -1
assert auth.totp_verify(key, auth.totp(key, 1_000_000), 1_000_000 + 90) is None

# %%
# A drifting token
# ----------------
# The token gains 5 seconds a day. With a fixed window of one step it is
# rejected within two weeks; when the server remembers the offset of each
# accepted code, the window follows the token.

results = {
    "fixed window": auth.totp_drift(key, drift=5.0, days=60),
    "resynchronized": auth.totp_drift(key, drift=5.0, days=60, resync=True),
}
for name, result in results.items():
    first = result.accepted.index(False) if False in result.accepted else None
    print(f"{name}: {sum(result.accepted)}/60 accepted, first rejection on day {first}")
fixed, resynced = results.values()
assert not all(fixed.accepted) and all(resynced.accepted)

ax = plot_totp_drift(results)
ax.set_title("A TOTP token gaining 5 s a day")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# With a 30-second step and a window of one step, after how many days does a
# token gaining :math:`\delta` seconds a day first risk rejection without
# resynchronization? Check your formula against ``totp_drift`` for
# :math:`\delta = 2, 5, 10`.
#
# A worked solution is in :doc:`/exercises/auth`.
