"""Entity authentication and matching conversations (Bellare and Rogaway, 1993).

A and B share a key K and authenticate with a symmetric challenge-response:

1. :math:`A \\to B: N_a`
2. :math:`B \\to A: N_b, \\mathrm{MAC}_K(N_a)`
3. :math:`A \\to B: \\mathrm{MAC}_K(N_b)`

Because A also plays the responder role, an attacker can open a second
session with A and *reflect* her own challenge back, so A answers it for
him. Bellare and Rogaway made "secure" precise: a party should accept
only if some session of the claimed peer has a *matching conversation*
with it. The reflection run is accepted without any matching session of
B. Putting the sender's name under the MAC,
:math:`\\mathrm{MAC}_K(B, N_a)`, removes the attack.
"""

import hashlib
import hmac
import random

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import ReflectionResult
from cybersecuritykit.protocols.utils.trace import transcript

__all__: list[str] = ["reflection_attack"]

Conversation = list[tuple[str, bytes]]


def _mac(key: bytes, sender: str, nonce: bytes, bind: bool) -> bytes:
    data = (sender.encode() + b"|" if bind else b"") + nonce
    return hmac.new(key, data, hashlib.sha256).digest()


def _label(sender: str, nonce: str, bind: bool) -> str:
    return f"MAC({sender}, {nonce})" if bind else f"MAC({nonce})"


def reflection_attack(
    *, bind_identities: bool = False, attacker: bool = True, seed: int = DEFAULT_SEED
) -> ReflectionResult:
    """Run the challenge-response honestly, or let M reflect A's challenge back to her.

    Parameters
    ----------
    bind_identities : bool, default False
        MAC the sender's name with the nonce.
    attacker : bool, default True
        Replace B by an attacker M who opens a second session with A.
    seed : int
        Seeds the key and nonces.

    Returns
    -------
    cybersecuritykit.protocols.core.base.ReflectionResult
        Whether A accepted, and whether a session of B matches A's.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> attack = protocols.reflection_attack()
    >>> attack.accepted, attack.matching
    (True, False)
    >>> protocols.reflection_attack(bind_identities=True).accepted
    False

    References
    ----------
    M. Bellare and P. Rogaway, "Entity authentication and key distribution",
    CRYPTO '93, LNCS 773, pp. 232-249.
    """
    _validation.seed(seed)
    rng = random.Random(seed)
    key, n_a, n_b = rng.randbytes(16), rng.randbytes(8), rng.randbytes(8)
    bind = bind_identities
    # Conversations as (direction, message) seen from A's first session and B's.
    alice: Conversation = [("out", n_a)]
    bob: Conversation = []
    if not attacker:
        bob = [("in", n_a), ("out", n_b + _mac(key, "B", n_a, bind))]
        alice.append(("in", bob[1][1]))
        accepted = hmac.compare_digest(bob[1][1][8:], _mac(key, "B", n_a, bind))
        reply = _mac(key, "A", n_b, bind)
        alice.append(("out", reply))
        bob.append(("in", reply))
        messages = [
            ("A", "B", "Na"),
            ("B", "A", f"Nb, {_label('B', 'Na', bind)}"),
            ("A", "B", _label("A", "Nb", bind)),
        ]
    else:
        # M opens A's second session with A's own challenge; A answers as responder.
        reflected = n_b + _mac(key, "A", n_a, bind)
        alice.append(("in", reflected))
        accepted = hmac.compare_digest(reflected[8:], _mac(key, "B", n_a, bind))
        messages = [
            ("A", "M(B)", "Na"),
            ("M(B)", "A", "Na"),
            ("A", "M(B)", f"Nb', {_label('A', 'Na', bind)}"),
            ("M(B)", "A", f"Nb', {_label('A', 'Na', bind)}"),
        ]
        if accepted:
            alice.append(("out", _mac(key, "A", n_b, bind)))
            messages.append(("A", "M(B)", _label("A", "Nb'", bind)))
    mirror = [("in" if d == "out" else "out", m) for d, m in bob]
    return ReflectionResult(accepted, accepted and mirror == alice, 2, transcript(messages))
