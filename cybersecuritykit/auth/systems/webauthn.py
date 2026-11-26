"""WebAuthn: origin-bound public-key credentials (W3C Recommendation, 2019).

W3C, "Web Authentication: An API for accessing Public Key Credentials,
Level 1", W3C Recommendation, 4 March 2019. A credential is a key pair scoped
to a relying-party ID (a domain). The browser writes the origin it actually
sees into the signed client data and refuses an RP ID that is not the page's
own domain or a parent of it, so a lookalike phishing page can neither get an
assertion for the real site nor relay one. A real deployment uses ECDSA or
RSA-PSS keys, CBOR attestation and signature counters; the toy signs with
:mod:`cybersecuritykit.auth.utils.rsa` and keeps only the origin checks.
"""

import hashlib
import random
from urllib.parse import urlsplit

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import (
    Assertion,
    Authenticator,
    PhishingOutcome,
    WebAuthnCredential,
)
from cybersecuritykit.auth.systems.otp import totp, totp_verify
from cybersecuritykit.auth.utils import rsa
from cybersecuritykit.constants import DEFAULT_SEED, EXAMPLE_DOMAIN

__all__ = ["phishing_campaign", "webauthn_get", "webauthn_register", "webauthn_verify"]

PHISHING_ORIGIN = "https://login-example.test"


def _host(origin: str) -> str:
    parts = urlsplit(origin)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"origin must be an https URL, not {origin!r}")
    return parts.hostname


def _signed_data(rp_id: str, origin: str, challenge: bytes) -> bytes:
    client_data = origin.encode() + b"|" + challenge
    return hashlib.sha256(rp_id.encode()).digest() + hashlib.sha256(client_data).digest()


def webauthn_register(rp_id: str, *, seed: int = DEFAULT_SEED) -> Authenticator:
    """Create a credential scoped to ``rp_id`` on a fresh toy authenticator.

    Parameters
    ----------
    rp_id : str
        The relying party's domain, non-empty.
    seed : int, optional
        Seed of the key generation and the credential ID.

    Returns
    -------
    Authenticator
        The authenticator, holding the private key.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.webauthn_register("example.test", seed=1).credential.rp_id
    'example.test'
    """
    if not isinstance(rp_id, str) or not rp_id:
        raise ValueError("rp_id must be a non-empty string")
    _validation.seed(seed)
    key = rsa.rsa_keypair(seed=seed)
    credential_id = random.Random(seed).randbytes(16)
    return Authenticator(WebAuthnCredential(rp_id, credential_id, key.n, key.e), key)


def webauthn_get(
    authenticator: Authenticator, origin: str, challenge: bytes, *, rp_id: str | None = None
) -> Assertion | None:
    """Ask the browser and authenticator for an assertion on behalf of a page.

    The browser takes the RP ID from the page (by default the page's own
    host) and refuses it unless the host equals it or is a subdomain of it;
    the authenticator then answers only if it holds a credential for that RP
    ID.

    Parameters
    ----------
    authenticator : Authenticator
        The user's authenticator.
    origin : str
        The page's ``https`` origin, as the browser sees it.
    challenge : bytes
        The challenge the page supplied.
    rp_id : str, optional
        The RP ID the page requests.

    Returns
    -------
    cybersecuritykit.auth.core.base.Assertion or None
        The signed assertion, or ``None`` when the browser or authenticator refuses.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> a = auth.webauthn_register("example.test", seed=1)
    >>> auth.webauthn_get(a, "https://login-example.test", b"c") is None
    True
    """
    host = _host(origin)
    _validation.byte_string(challenge, "challenge")
    rp = host if rp_id is None else rp_id
    if host != rp and not host.endswith("." + rp):
        return None
    if rp != authenticator.credential.rp_id:
        return None
    signature = rsa.rsa_sign(authenticator.key, _signed_data(rp, origin, challenge))
    return Assertion(origin, challenge, hashlib.sha256(rp.encode()).digest(), signature)


def webauthn_verify(
    credential: WebAuthnCredential, assertion: Assertion, challenge: bytes, expected_origin: str
) -> bool:
    """The relying party's check of an assertion.

    Parameters
    ----------
    credential : WebAuthnCredential
        The stored public credential.
    assertion : cybersecuritykit.auth.core.base.Assertion
        The assertion received.
    challenge : bytes
        The challenge the server issued.
    expected_origin : str
        The server's own origin.

    Returns
    -------
    bool
        Whether origin, challenge, RP ID hash and signature all check out.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> a = auth.webauthn_register("example.test", seed=1)
    >>> got = auth.webauthn_get(a, "https://example.test", b"c")
    >>> auth.webauthn_verify(a.credential, got, b"c", "https://example.test")
    True
    """
    if assertion.origin != expected_origin or assertion.challenge != challenge:
        return False
    if assertion.rp_id_hash != hashlib.sha256(credential.rp_id.encode()).digest():
        return False
    data = _signed_data(credential.rp_id, assertion.origin, assertion.challenge)
    return rsa.rsa_verify(credential.n, credential.e, data, assertion.signature)


def phishing_campaign(
    users: int, *, click_rate: float = 0.3, seed: int = DEFAULT_SEED
) -> PhishingOutcome:
    """Send a lookalike-domain lure and relay what the victims type in real time.

    A fooled user enters a password and a TOTP code on
    ``https://login-example.test``; the attacker forwards both to
    ``https://example.test`` within a few seconds, well inside the code's
    window. The same user's authenticator asked by the phishing page returns
    nothing the real site will accept.

    Parameters
    ----------
    users : int
        Users who receive the lure, at least 1.
    click_rate : float, optional
        Probability that a user is fooled.
    seed : int, optional
        Seed of the campaign.

    Returns
    -------
    PhishingOutcome
        Victims and takeovers under each second factor.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> outcome = auth.phishing_campaign(20, seed=1)
    >>> outcome.totp_takeovers == outcome.fooled, outcome.webauthn_takeovers
    (True, 0)
    """
    _validation.integer(users, "users", minimum=1)
    _validation.probability(click_rate, "click_rate")
    _validation.seed(seed)
    rng = random.Random(seed)
    real = f"https://{EXAMPLE_DOMAIN}"
    authenticator = webauthn_register(EXAMPLE_DOMAIN, seed=seed)
    fooled = totp_takeovers = webauthn_takeovers = 0
    for _ in range(users):
        key = rng.randbytes(20)
        now = rng.uniform(1.7e9, 1.8e9)
        if rng.random() >= click_rate:
            continue
        fooled += 1
        relayed_at = now + rng.uniform(1.0, 20.0)
        totp_takeovers += int(totp_verify(key, totp(key, now), relayed_at) is not None)
        challenge = rng.randbytes(16)
        assertion = webauthn_get(authenticator, PHISHING_ORIGIN, challenge, rp_id=EXAMPLE_DOMAIN)
        relayed = assertion is not None and webauthn_verify(
            authenticator.credential, assertion, challenge, real
        )
        webauthn_takeovers += int(relayed)
    return PhishingOutcome(users, fooled, totp_takeovers, webauthn_takeovers)
