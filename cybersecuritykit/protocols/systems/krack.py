"""KRACK: key reinstallation in the WPA2 four-way handshake (Vanhoef and Piessens, 2017).

The four-way handshake turns a pairwise master key (PMK) and two nonces
into a session key, the PTK:

1. AP :math:`\\to` client: ANonce
2. client :math:`\\to` AP: SNonce, MIC
3. AP :math:`\\to` client: GTK, MIC (install the key)
4. client :math:`\\to` AP: ACK

On message 3 the client installs the PTK and resets its packet number,
the nonce of the data-confidentiality protocol, to zero. If message 4 is
lost the AP retransmits message 3, and the standard told the client to
install the key again, which resets the packet number again. An attacker
on the radio path who blocks message 4 can trigger that reinstallation at
will, and the client then encrypts new frames with packet numbers, and so
keystreams, it has already used. Two frames under one keystream XOR to the
XOR of their plaintexts, and one known plaintext reveals the other. The
patch is to ignore a retransmitted message 3 for a key already installed.

The cipher here is the package's HMAC counter-mode keystream, standing in
for CCMP's AES-CTR; the reuse is the same.
"""

import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import KRACKResult
from cybersecuritykit.protocols.utils.symmetric import hkdf, keystream
from cybersecuritykit.protocols.utils.trace import transcript

__all__: list[str] = ["krack_attack"]

_FRAMES = (
    b"\xaa\xaa\x03\x00\x00\x00\x08\x06 ARP request: who has 192.0.2.1?",
    b"user=alice&pin=4711&action=unlock-door-3",
    b"POST /login.test password=correct-horse!",
    b"keep-alive keep-alive keep-alive keep-al",
)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


def krack_attack(
    frames: Sequence[bytes] = _FRAMES,
    *,
    patched: bool = False,
    reinstall_after: int = 2,
    seed: int = DEFAULT_SEED,
) -> KRACKResult:
    """Block message 4, replay message 3, and look for reused packet numbers.

    The client sends ``reinstall_after`` frames, then receives the
    retransmitted message 3, then sends the rest. The attacker knows the
    first frame's plaintext (a predictable header, as real frames have) and
    uses it on the first frame that shares its packet number.

    Parameters
    ----------
    frames : sequence of bytes
        The client's data-frame plaintexts.
    patched : bool, default False
        The client ignores a message 3 for a key it already installed.
    reinstall_after : int, default 2
        How many frames go out before the replayed message 3 arrives.
    seed : int
        Seeds the PMK and both nonces.

    Returns
    -------
    KRACKResult
        The packet number of every frame, the frame pairs that share a
        keystream, and the plaintext the attacker recovered, if any.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> result = protocols.krack_attack()
    >>> result.nonces, result.reused
    ((1, 2, 1, 2), ((0, 2), (1, 3)))
    >>> result.recovered
    b'POST /login.test password=correct-horse!'
    >>> protocols.krack_attack(patched=True).reused
    ()

    References
    ----------
    M. Vanhoef and F. Piessens, "Key reinstallation attacks: forcing nonce
    reuse in WPA2", ACM CCS 2017, pp. 1313-1328.
    """
    frames = tuple(frames)
    if not frames:
        raise ValueError("frames must not be empty")
    for frame in frames:
        _validation.byte_string(frame, "frame")
    _validation.integer(reinstall_after, "reinstall_after")
    if reinstall_after > len(frames):
        raise ValueError("reinstall_after cannot exceed the number of frames")
    _validation.seed(seed)
    rng = random.Random(seed)
    pmk, anonce, snonce = rng.randbytes(32), rng.randbytes(32), rng.randbytes(32)
    ptk = hkdf(pmk, salt=anonce + snonce, info=b"Pairwise key expansion")
    messages = [
        ("AP", "C", "msg1: ANonce"),
        ("C", "AP", "msg2: SNonce, MIC"),
        ("AP", "C", "msg3: GTK, MIC; C installs PTK, PN = 0"),
        ("C", "M", "msg4: ACK (blocked)"),
    ]
    nonces: list[int] = []
    ciphertexts: list[bytes] = []
    pn = 0
    for i, frame in enumerate(frames):
        if i == reinstall_after:
            label = "ignored: key already installed" if patched else "reinstall PTK, PN = 0"
            messages.append(("M", "C", f"msg3 (retransmitted): {label}"))
            if not patched:
                pn = 0
        pn += 1
        nonces.append(pn)
        ciphertexts.append(_xor(frame, keystream(ptk, pn.to_bytes(6, "big"), len(frame))))
        messages.append(("C", "AP", f"data frame {i}, PN = {pn}"))
    reused = tuple(
        (i, j)
        for i in range(len(nonces))
        for j in range(i + 1, len(nonces))
        if nonces[i] == nonces[j]
    )
    recovered = None
    partner = next((j for i, j in reused if i == 0), None)
    if partner is not None:
        recovered = _xor(_xor(ciphertexts[0], ciphertexts[partner]), frames[0])
    return KRACKResult(patched, tuple(nonces), reused, recovered, transcript(messages))
