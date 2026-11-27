"""Downgrade attacks on negotiation: SSL cipher-suite rollback (1996) and Logjam (2015).

A handshake starts with the client listing what it supports and the server
picking one option. If nothing authenticates that exchange, an attacker in
the middle can delete the strong options so the parties settle on a weak
one. Wagner and Schneier's analysis of SSL 3.0 showed how its Finished
messages, a MAC over the whole handshake under the new master secret,
catch the cipher-suite rollback that SSL 2.0 allowed.

Logjam showed the same idea twenty years later: TLS servers still
accepting ``DHE_EXPORT`` would sign a 512-bit group, and since the
signature does not cover the chosen suite the client accepted that group
for ordinary DHE. A precomputed discrete logarithm then gives the attacker
the session secret in time to forge both Finished messages. The toy
groups are 32-48 bits so that baby-step giant-step stands in for the
number field sieve.
"""

import hashlib
import hmac
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import LogjamResult, NegotiationResult
from cybersecuritykit.protocols.systems.diffie_hellman import (
    dh_group,
    dh_keypair,
    dh_shared_secret,
    discrete_log,
)
from cybersecuritykit.protocols.utils.symmetric import pack
from cybersecuritykit.protocols.utils.trace import transcript

__all__: list[str] = ["CIPHER_SUITES", "logjam_attack", "ssl_negotiate"]

CIPHER_SUITES: tuple[str, ...] = (
    "DHE_RSA_AES_128_SHA",
    "RSA_3DES_EDE_SHA",
    "RSA_RC4_128_MD5",
    "DHE_RSA_EXPORT_DES40_SHA",
    "RSA_EXPORT_RC4_40_MD5",
)
"""tuple[str, ...]: Toy cipher-suite names, strongest first; export-grade suites last."""


def _finished(master: bytes, role: bytes, suites: Sequence[str]) -> bytes:
    data = pack(role, *(s.encode() for s in suites))
    return hmac.new(master, data, hashlib.sha256).digest()


def ssl_negotiate(
    client_suites: Sequence[str] | None = None,
    server_suites: Sequence[str] | None = None,
    *,
    version: int = 3,
    attacker: bool = True,
    seed: int = DEFAULT_SEED,
) -> NegotiationResult:
    """Negotiate a cipher suite while an attacker strips the client's strong suites.

    The attacker keeps only the export-grade suites of the client's offer
    (if it has any). The server picks its most preferred suite among those
    it received. In SSL 3.0 both sides then MAC the handshake they saw in
    their Finished messages, so the rewritten offer is detected.

    Parameters
    ----------
    client_suites, server_suites : sequence of str, optional
        Each side's suites in order of preference; default
        :data:`CIPHER_SUITES`.
    version : {2, 3}, default 3
        SSL 2.0 has no handshake MAC; SSL 3.0 has Finished messages.
    attacker : bool, default True
        Put the rewriting attacker on the path.
    seed : int
        Seeds the master secret.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.ssl_negotiate(version=2).chosen
    'DHE_RSA_EXPORT_DES40_SHA'
    >>> protocols.ssl_negotiate(version=3).detected
    True

    References
    ----------
    D. Wagner and B. Schneier, "Analysis of the SSL 3.0 protocol", Second
    USENIX Workshop on Electronic Commerce, 1996, pp. 29-40.
    """
    if version not in (2, 3):
        raise ValueError(f"version must be 2 or 3, not {version!r}")
    _validation.seed(seed)
    offered = tuple(client_suites or CIPHER_SUITES)
    server = tuple(server_suites or CIPHER_SUITES)
    export = tuple(s for s in offered if "EXPORT" in s)
    received = export if attacker and export else offered
    common = [s for s in server if s in received]
    if not common:
        raise ValueError("client and server share no common cipher suite")
    chosen = common[0]
    honest = next(s for s in server if s in offered)
    messages = [
        ("C", "M", f"ClientHello {', '.join(offered)}"),
        ("M", "S", f"ClientHello {', '.join(received)}"),
        ("S", "C", f"ServerHello {chosen}"),
    ]
    detected = False
    if version == 3:
        master = random.Random(seed).randbytes(48)
        client_mac = _finished(master, b"client", offered)
        detected = not hmac.compare_digest(client_mac, _finished(master, b"client", received))
        messages.append(("C", "S", "Finished = MAC(master, handshake)"))
        if detected:
            messages.append(("S", "C", "alert: Finished does not verify"))
            return NegotiationResult(offered, received, None, False, True, transcript(messages))
    return NegotiationResult(
        offered, received, chosen, chosen != honest, detected, transcript(messages)
    )


def logjam_attack(
    *,
    export_bits: int = 32,
    budget: int = 1_000_000,
    min_group_bits: int = 0,
    seed: int = DEFAULT_SEED,
) -> LogjamResult:
    """Downgrade a DHE handshake to an export-grade group and solve its discrete log.

    Parameters
    ----------
    export_bits : int, default 32
        Size of the server's export group (real export groups had 512 bits).
    budget : int, default 1_000_000
        The attacker's baby-step giant-step budget.
    min_group_bits : int, default 0
        The client rejects groups smaller than this: the post-Logjam fix.
    seed : int
        Seeds the group and the key pairs.

    Returns
    -------
    LogjamResult
        Whether the attacker learnt the secret, and the discrete-log search.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.logjam_attack(export_bits=32).success
    True
    >>> protocols.logjam_attack(export_bits=32, min_group_bits=1024).aborted
    True

    References
    ----------
    D. Adrian et al., "Imperfect forward secrecy: how Diffie-Hellman fails
    in practice", ACM CCS 2015, pp. 5-17.
    """
    _validation.integer(budget, "budget", minimum=1)
    _validation.integer(min_group_bits, "min_group_bits")
    _validation.seed(seed)
    group = dh_group(export_bits, seed=seed)
    rng = random.Random(seed)
    server = dh_keypair(group, seed=rng.getrandbits(32))
    messages = [
        ("C", "M", "ClientHello DHE"),
        ("M", "S", "ClientHello DHE_EXPORT"),
        ("S", "M", "ServerHello DHE_EXPORT, p, g, g^b, sig(p, g, g^b)"),
        ("M", "C", "ServerHello DHE, p, g, g^b, sig(p, g, g^b)"),
    ]
    # The signature covers the group, not the suite, so it still verifies.
    if group.bits < min_group_bits:
        return LogjamResult(group.bits, False, True, None, transcript(messages))
    client = dh_keypair(group, seed=rng.getrandbits(32))
    messages.append(("C", "M", "g^a, Finished"))
    dlog = discrete_log(group, server.public, budget=budget)
    success = False
    if dlog.exponent is not None:
        stolen = pow(client.public, dlog.exponent, group.p)
        success = stolen == dh_shared_secret(server, client.public)
        messages += [("M", "S", "g^a, Finished (forged)"), ("M", "C", "Finished (forged)")]
    return LogjamResult(group.bits, success, False, dlog, transcript(messages))
