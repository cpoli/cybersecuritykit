"""The TLS 1.3 handshake (RFC 8446, 2018): a transcript-signed, downgrade-resistant design.

TLS 1.3 answered two decades of attacks on the earlier versions:
renegotiation was removed, RSA key transport (Bleichenbacher) and static
Diffie-Hellman were dropped, every key exchange is ephemeral, and export
and other weak suites are gone. Three mechanisms carry the security
argument, all modelled here:

* a **key schedule** that runs every secret through HKDF with the hash
  of the transcript so far, so both sides' keys depend on every byte
  either has sent;
* **CertificateVerify**, the server's signature over the transcript hash,
  so a man in the middle who swaps the key share is caught (the attack
  of :func:`~cybersecuritykit.protocols.systems.diffie_hellman.dh_mitm`);
* a **downgrade sentinel**: a TLS 1.3 server that is pushed to negotiate
  TLS 1.2 writes ``DOWNGRD\\x01`` into the last eight bytes of its random,
  which TLS 1.2 signs, and a TLS 1.3 client that sees it aborts (the
  attacks of :func:`~cybersecuritykit.protocols.systems.negotiation.ssl_negotiate`
  and :func:`~cybersecuritykit.protocols.systems.negotiation.logjam_attack`).

The design was co-developed with formal analysis (Tamarin, ProVerif and
computational proofs) before standardisation. Here the group is the toy
:func:`~cybersecuritykit.protocols.systems.diffie_hellman.dh_group`, the certificate key is
toy RSA, the record layer is not modelled, and the key schedule keeps only the handshake and
application secrets.
"""

import hashlib
import hmac
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED, EXAMPLE_DOMAIN
from cybersecuritykit.protocols.core.base import TLS13Result
from cybersecuritykit.protocols.systems.diffie_hellman import (
    dh_group,
    dh_keypair,
    dh_shared_secret,
)
from cybersecuritykit.protocols.systems.rsa import rsa_keygen, rsa_sign, rsa_verify
from cybersecuritykit.protocols.utils.symmetric import pack
from cybersecuritykit.protocols.utils.trace import encode_int, transcript

__all__: list[str] = ["TLS13_ATTACKS", "tls13_handshake"]

TLS13_ATTACKS: tuple[str, ...] = ("none", "downgrade", "key_share")
"""The attacker behaviours :func:`tls13_handshake` accepts."""

_SENTINEL = b"DOWNGRD\x01"


def _hash(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()


def _expand_label(secret: bytes, label: str, context: bytes) -> bytes:
    info = pack(b"tls13 " + label.encode(), context)
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()


def _schedule(dhe: bytes, hello_hash: bytes, final_hash: bytes) -> tuple[bytes, bytes]:
    """Handshake secret from the hellos, then the client application secret."""
    derived = _expand_label(_extract(b"", bytes(32)), "derived", _hash())
    handshake = _extract(derived, dhe)
    hs_traffic = _expand_label(handshake, "c hs traffic", hello_hash)
    master = _extract(_expand_label(handshake, "derived", _hash()), bytes(32))
    return hs_traffic, _expand_label(master, "c ap traffic", final_hash)


def tls13_handshake(attack: str = "none", *, seed: int = DEFAULT_SEED) -> TLS13Result:
    """Run a TLS 1.3-shaped full handshake against an optional active attacker.

    Parameters
    ----------
    attack : {"none", "downgrade", "key_share"}
        ``"downgrade"`` strips TLS 1.3 from the client's
        ``supported_versions``; ``"key_share"`` replaces the server's key
        share with the attacker's.
    seed : int
        Seeds the group, the certificate key and both key shares.

    Returns
    -------
    TLS13Result
        The negotiated version, the check that caught the attack, and the
        application secret each side derived (empty after an abort).

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> ok = protocols.tls13_handshake(seed=1)
    >>> ok.completed, ok.client_secret == ok.server_secret
    (True, True)
    >>> protocols.tls13_handshake("downgrade", seed=1).detected
    'downgrade sentinel'
    >>> protocols.tls13_handshake("key_share", seed=1).detected
    'CertificateVerify'

    References
    ----------
    E. Rescorla, "The Transport Layer Security (TLS) protocol version 1.3",
    RFC 8446, August 2018, sections 4.1.3, 4.4.3 and 7.1.
    """
    if attack not in TLS13_ATTACKS:
        raise ValueError(f"attack must be one of {TLS13_ATTACKS}")
    _validation.seed(seed)
    rng = random.Random(seed)
    group = dh_group(seed=rng.getrandbits(32))
    cert = rsa_keygen(128, seed=rng.getrandbits(32))
    x = dh_keypair(group, seed=rng.getrandbits(32))
    y = dh_keypair(group, seed=rng.getrandbits(32))
    m = dh_keypair(group, seed=rng.getrandbits(32))
    server = f"www.{EXAMPLE_DOMAIN}"

    client_random = rng.randbytes(32)
    client_hello = pack(b"ClientHello", client_random, b"1.3,1.2", encode_int(x.public))
    messages = [("C", "S", f"ClientHello SNI={server}, supported_versions, key_share g^x")]
    if attack == "downgrade":
        # A TLS 1.3 server pushed down to TLS 1.2 ends its random with the
        # sentinel; TLS 1.2 signs the randoms, so M cannot remove it.
        server_random = rng.randbytes(24) + _SENTINEL
        messages = [
            ("C", "M", messages[0][2]),
            ("M", "S", "ClientHello, supported_versions without 1.3"),
            ("S", "C", f"ServerHello TLS 1.2, random ...{server_random[-8:]!r}"),
            ("C", "C", "abort: downgrade sentinel in ServerHello.random"),
        ]
        return TLS13Result(
            attack, False, "TLS 1.2", "downgrade sentinel", b"", b"", transcript(messages)
        )

    server_random = rng.randbytes(32)
    server_hello = pack(b"ServerHello", server_random, b"1.3", encode_int(y.public))
    certificate = pack(b"Certificate", server.encode(), encode_int(cert.public.n))
    signature = rsa_sign(cert.private, _hash(client_hello, server_hello, certificate))
    server_dhe = encode_int(dh_shared_secret(y, x.public))
    seen_hello, client_dhe = server_hello, server_dhe
    messages.append(("S", "C", "ServerHello key_share g^y"))
    if attack == "key_share":
        seen_hello = pack(b"ServerHello", server_random, b"1.3", encode_int(m.public))
        client_dhe = encode_int(dh_shared_secret(x, m.public))
        messages[-1] = ("S", "M", messages[-1][2])
        messages.append(("M", "C", "ServerHello key_share g^m"))
    messages.append(("S", "C", "{EncryptedExtensions, Certificate, CertificateVerify, Finished}"))
    if not rsa_verify(cert.public, _hash(client_hello, seen_hello, certificate), signature):
        messages.append(("C", "C", "abort: CertificateVerify does not cover this transcript"))
        return TLS13Result(
            attack, False, "TLS 1.3", "CertificateVerify", b"", b"", transcript(messages)
        )

    _, server_secret = _schedule(
        server_dhe,
        _hash(client_hello, server_hello),
        _hash(client_hello, server_hello, certificate),
    )
    _, client_secret = _schedule(
        client_dhe, _hash(client_hello, seen_hello), _hash(client_hello, seen_hello, certificate)
    )
    messages.append(("C", "S", "{Finished}"))
    return TLS13Result(
        attack, True, "TLS 1.3", None, client_secret, server_secret, transcript(messages)
    )
