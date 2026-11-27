"""Identity misbinding in signed Diffie-Hellman and the SIGMA fix (Krawczyk, 2003).

Signing the Diffie-Hellman values stops the man in the middle of
:func:`~cybersecuritykit.protocols.systems.diffie_hellman.dh_mitm`,
but signatures alone do not say *who the key is shared with*. In the plain signed exchange

1. :math:`A \\to B: g^x`
2. :math:`B \\to A: g^y, B, \\mathrm{sig}_B(g^x, g^y)`
3. :math:`A \\to B: A, \\mathrm{sig}_A(g^y, g^x)`

an insider M, who has a certified key of her own, replaces the last
message by :math:`M, \\mathrm{sig}_M(g^y, g^x)`. B accepts and believes
he shares the key with M, while A believes she shares it with B: an
*identity misbinding* (Diffie, van Oorschot and Wiener, 1992). M never
learns the key, but B credits M with everything A sends. SIGMA
("SIGn-and-MAc") adds :math:`\\mathrm{MAC}_{K_m}(A)` under a key derived
from :math:`g^{xy}`; M cannot compute it for her own name, so B rejects.
"""

import hashlib
import hmac
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import SigmaResult
from cybersecuritykit.protocols.systems.diffie_hellman import (
    dh_group,
    dh_keypair,
    dh_shared_secret,
)
from cybersecuritykit.protocols.systems.rsa import rsa_keygen, rsa_sign, rsa_verify
from cybersecuritykit.protocols.utils.symmetric import hkdf, pack
from cybersecuritykit.protocols.utils.trace import encode_int, transcript

__all__: list[str] = ["signed_dh"]


def _mac(key: bytes, identity: str) -> bytes:
    return hmac.new(key, identity.encode(), hashlib.sha256).digest()


def signed_dh(
    *, sigma: bool = False, attacker: bool = True, seed: int = DEFAULT_SEED
) -> SigmaResult:
    """Run signed Diffie-Hellman, or SIGMA, with an optional misbinding insider.

    Parameters
    ----------
    sigma : bool, default False
        Add the SIGMA MAC over each sender's identity.
    attacker : bool, default True
        Let the insider M replace A's identity and signature with her own.
    seed : int
        Seeds the group, the RSA keys and the exponents.

    Returns
    -------
    SigmaResult
        Whom each side believes it talks to, and whether their keys agree.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> plain = protocols.signed_dh(seed=1)
    >>> plain.alice_peer, plain.bob_peer, plain.misbinding
    ('B', 'M', True)
    >>> protocols.signed_dh(sigma=True, seed=1).bob_peer is None
    True

    References
    ----------
    H. Krawczyk, "SIGMA: the 'SIGn-and-MAc' approach to authenticated
    Diffie-Hellman and its use in the IKE protocols", CRYPTO 2003,
    LNCS 2729, pp. 400-425.
    """
    _validation.seed(seed)
    rng = random.Random(seed)
    group = dh_group(seed=rng.getrandbits(32))
    keys = {name: rsa_keygen(128, seed=rng.getrandbits(32)) for name in ("A", "B", "M")}
    x = dh_keypair(group, seed=rng.getrandbits(32))
    y = dh_keypair(group, seed=rng.getrandbits(32))
    gx, gy = encode_int(x.public), encode_int(y.public)
    alice_key = hkdf(encode_int(dh_shared_secret(x, y.public)), info=b"sigma km")
    bob_key = hkdf(encode_int(dh_shared_secret(y, x.public)), info=b"sigma km")
    mac_label = ", MAC_Km({})" if sigma else ""

    # Message 2: B signs (g^x, g^y); A checks it under B's key (and B's MAC).
    sig_b = rsa_sign(keys["B"].private, pack(gx, gy))
    alice_ok = rsa_verify(keys["B"].public, pack(gx, gy), sig_b) and (
        not sigma or hmac.compare_digest(_mac(alice_key, "B"), _mac(bob_key, "B"))
    )
    # Message 3: A's identity, signature and MAC; M may swap in her own.
    sig_a = rsa_sign(keys["A"].private, pack(gy, gx))
    mac_a = _mac(alice_key, "A")
    claimed, signature = "A", sig_a
    messages = [("A", "B", "g^x"), ("B", "A", "g^y, B, sig_B(g^x, g^y)" + mac_label.format("B"))]
    messages.append(("A", "B", "A, sig_A(g^y, g^x)" + mac_label.format("A")))
    if attacker:
        # M re-signs with her own key but can only forward A's MAC.
        claimed, signature = "M", rsa_sign(keys["M"].private, pack(gy, gx))
        messages[-1] = ("A", "M", messages[-1][2])
        messages.append(("M", "B", "M, sig_M(g^y, g^x)" + mac_label.format("A")))
    bob_ok = rsa_verify(keys[claimed].public, pack(gy, gx), signature) and (
        not sigma or hmac.compare_digest(mac_a, _mac(bob_key, claimed))
    )
    alice_peer = "B" if alice_ok else None
    bob_peer = claimed if bob_ok else None
    keys_match = alice_key == bob_key
    misbinding = bob_peer is not None and alice_peer is not None and bob_peer != "A"
    return SigmaResult(
        "sigma" if sigma else "signed-dh",
        alice_peer,
        bob_peer,
        keys_match,
        misbinding and keys_match,
        transcript(messages),
    )
