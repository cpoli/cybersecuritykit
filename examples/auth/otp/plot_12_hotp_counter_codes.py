r"""
HMAC-based one-time passwords (HOTP, RFC 4226, 2005)
====================================================

A hash chain runs out. HOTP, written by the Initiative for Open
Authentication and published as RFC 4226, keeps a shared key :math:`K` and a
counter :math:`C` on both the token and the server instead, and shows

.. math::

   \mathrm{HOTP}(K, C) = \mathrm{Truncate}\big(\mathrm{HMAC\text{-}SHA1}(K, C)\big)
   \bmod 10^{d},

where dynamic truncation reads four bytes at an offset given by the tag's
last nibble. Reproduce the RFC's test vectors, resynchronize a token pressed
while offline, and bound the chance of guessing a code.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_guess_probability

auth = csk.auth

# %%
# RFC 4226 test vectors
# ---------------------
# Appendix D lists the codes for the ASCII key ``12345678901234567890`` and
# counters 0 to 9.

key = b"12345678901234567890"
rfc = ["755224", "287082", "359152", "969429", "338314"]
rfc += ["254676", "287922", "162583", "399871", "520489"]
codes = [auth.hotp(key, c) for c in range(10)]
print(codes)
assert codes == rfc

# %%
# A token that ran ahead
# ----------------------
# The user pressed the button three times without logging in. The server's
# look-ahead window finds the code at counter 3 and resynchronizes to 4; a
# window of 2 is too small.

typed = auth.hotp(key, 3)
assert auth.hotp_verify(key, typed, 0, look_ahead=10) == 4
assert auth.hotp_verify(key, typed, 0, look_ahead=2) is None
assert auth.hotp_verify(key, typed, 4) is None

# %%
# The cost of the window
# ----------------------
# Every counter value in the window is a code an attacker could hit: with
# :math:`s` accepted values and :math:`v` attempts, RFC 4226 bounds success by
# :math:`s v / 10^d`.

for look_ahead in (0, 10, 100):
    p = auth.hotp_guess_probability(5, look_ahead=look_ahead)
    print(f"look-ahead {look_ahead:3d}: P(success in 5 guesses) <= {p:.1e}")
assert auth.hotp_guess_probability(5, look_ahead=10) == 11 * 5 / 10**6

ax = plot_guess_probability([1, 3, 10, 30, 100, 300, 1000])
ax.set_title("Blind guessing against HOTP")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# A server allows 10 failed attempts before locking an account and a
# look-ahead of 10. How many digits does the code need to keep the attacker's
# success below one in a million?
#
# A worked solution is in :doc:`/exercises/auth`.
