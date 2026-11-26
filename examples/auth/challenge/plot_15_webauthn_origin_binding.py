r"""
WebAuthn origin binding against phishing (W3C, 2019)
====================================================

One-time codes stop replay a day later, not relay a second later: a phishing
page that forwards the code at once logs in as the user. WebAuthn, a W3C
Recommendation since March 2019, gives each site its own key pair scoped to a
relying-party ID and has the browser, not the user, state where the request
came from. The authenticator signs

.. math::

   \sigma = \mathrm{Sign}_{sk}\big(H(\text{rpId}) \,\|\,
   H(\text{origin} \,\|\, \text{challenge})\big),

and the site rejects any assertion whose origin is not its own. Register a
toy credential for ``example.test``, ask for assertions from the real and a
lookalike origin, and run a simulated phishing campaign.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.auth.visualizers import plot_phishing

auth = csk.auth

# %%
# The real site
# -------------
# The credential is scoped to ``example.test``; an assertion requested from
# that origin verifies, and a subdomain such as ``login.example.test`` may
# claim the parent RP ID.

real = "https://example.test"
authenticator = auth.webauthn_register("example.test", seed=2019)
challenge = b"server challenge 1"
assertion = auth.webauthn_get(authenticator, real, challenge)
assert assertion is not None
assert auth.webauthn_verify(authenticator.credential, assertion, challenge, real)
assert not auth.webauthn_verify(authenticator.credential, assertion, b"other", real)
sub = auth.webauthn_get(
    authenticator, "https://login.example.test", challenge, rp_id="example.test"
)
assert sub is not None

# %%
# The lookalike page
# ------------------
# ``login-example.test`` is not ``example.test`` or a subdomain of it. The
# browser refuses to let it claim the real RP ID, and the authenticator has
# no credential for its own.

phish = "https://login-example.test"
print(auth.webauthn_get(authenticator, phish, challenge, rp_id="example.test"))
assert auth.webauthn_get(authenticator, phish, challenge, rp_id="example.test") is None
assert auth.webauthn_get(authenticator, phish, challenge) is None

# %%
# A phishing campaign
# -------------------
# Two hundred users receive the lure and about 30% are fooled. The attacker
# relays each victim's password and TOTP code within 20 seconds, which always
# works, and gets nothing usable from their authenticators.

outcome = auth.phishing_campaign(200, click_rate=0.3, seed=2019)
print(outcome)
assert outcome.fooled > 30
assert outcome.totp_takeovers == outcome.fooled and outcome.webauthn_takeovers == 0

ax = plot_phishing(outcome)
ax.set_title("Account takeovers after a relayed phishing lure")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Suppose a browser bug let the phishing page set the RP ID to ``example.test``.
# Which check in ``webauthn_verify`` would still reject the relayed assertion,
# and why does that check depend on the browser too?
#
# A worked solution is in :doc:`/exercises/auth`.
