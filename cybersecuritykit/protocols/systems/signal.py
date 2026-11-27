"""Signal's X3DH key agreement and the double ratchet (Marlinspike and Perrin, 2016).

**X3DH** lets Alice start a conversation with an offline Bob. Bob has
published an identity key :math:`IK_B`, a signed prekey :math:`SPK_B` and
one-time prekeys :math:`OPK_B`. Alice, with identity key :math:`IK_A`
and a fresh ephemeral key :math:`EK_A`, checks the prekey signature and
computes

.. math::

   SK = \\mathrm{KDF}\\bigl(DH(IK_A, SPK_B) \\,\\|\\, DH(EK_A, IK_B) \\,\\|\\,
        DH(EK_A, SPK_B) \\,\\|\\, DH(EK_A, OPK_B)\\bigr).

The first two terms authenticate both identities; the last two give
forward secrecy.

The **double ratchet** then derives a new key for every message. A
symmetric *chain* ratchet steps :math:`CK \\to (CK', MK)` with HMAC, so
old message keys cannot be recomputed from the current state (forward
secrecy). Each time the conversation changes direction the new sender
draws a fresh Diffie-Hellman key and mixes :math:`DH` into the root key,
so an attacker who copied the state loses track at the next exchange
(post-compromise security, "self-healing").

Here the Diffie-Hellman operations run in the package's toy
:func:`~cybersecuritykit.protocols.systems.diffie_hellman.dh_group` (where
Signal uses X25519), Bob's prekey is signed with toy RSA (where Signal
uses XEdDSA with the identity key), and messages are delivered in order,
so the skipped-message-key store is not modelled.
"""

import copy
import hashlib
import hmac
import random
from collections.abc import Sequence
from dataclasses import dataclass

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import (
    DHGroup,
    DHKeyPair,
    RatchetCompromise,
    RatchetMessage,
    RatchetSession,
    X3DHResult,
)
from cybersecuritykit.protocols.systems.diffie_hellman import (
    dh_group,
    dh_keypair,
    dh_shared_secret,
)
from cybersecuritykit.protocols.systems.rsa import rsa_keygen, rsa_sign, rsa_verify
from cybersecuritykit.protocols.utils.symmetric import hkdf, open_box, pack, seal_box
from cybersecuritykit.protocols.utils.trace import encode_int, transcript

__all__: list[str] = ["double_ratchet", "ratchet_compromise", "x3dh"]

_BITS = 64


def _dh(pair: DHKeyPair, public: int) -> bytes:
    return encode_int(dh_shared_secret(pair, public))


def x3dh(
    *, one_time_prekey: bool = True, forge_prekey: bool = False, seed: int = DEFAULT_SEED
) -> X3DHResult:
    """Run X3DH from Bob's published prekey bundle to a shared secret.

    Parameters
    ----------
    one_time_prekey : bool, default True
        Bob's bundle still has a one-time prekey (the fourth DH term).
    forge_prekey : bool, default False
        A server or attacker replaces Bob's signed prekey with its own; the
        signature check fails and Alice aborts with an empty key.
    seed : int
        Seeds the group and all key pairs.

    Returns
    -------
    X3DHResult
        The secret each side derived (empty when Alice aborted).

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.x3dh(seed=1).agreed
    True
    >>> protocols.x3dh(forge_prekey=True, seed=1).signature_valid
    False

    References
    ----------
    M. Marlinspike and T. Perrin, "The X3DH key agreement protocol",
    Signal specification, revision 1, 4 November 2016.
    """
    _validation.seed(seed)
    rng = random.Random(seed)
    group = dh_group(_BITS, seed=rng.getrandbits(32))
    ik_a, ek_a, ik_b, spk_b, opk_b, fake = (
        dh_keypair(group, seed=rng.getrandbits(32)) for _ in range(6)
    )
    signing = rsa_keygen(128, seed=rng.getrandbits(32))
    signature = rsa_sign(signing.private, encode_int(spk_b.public))
    published = fake if forge_prekey else spk_b
    bundle = "IK_B, SPK_B, sig(SPK_B)" + (", OPK_B" if one_time_prekey else "")
    messages = [("B", "server", f"publish {bundle}")]
    if forge_prekey:
        messages.append(("M", "A", "IK_B, SPK_M, sig(SPK_B)"))
    else:
        messages.append(("server", "A", bundle))
    valid = rsa_verify(signing.public, encode_int(published.public), signature)
    if not valid:
        messages.append(("A", "A", "abort: prekey signature fails"))
        return X3DHResult(b"", b"", False, one_time_prekey, transcript(messages))
    alice_parts = [_dh(ik_a, spk_b.public), _dh(ek_a, ik_b.public), _dh(ek_a, spk_b.public)]
    bob_parts = [_dh(spk_b, ik_a.public), _dh(ik_b, ek_a.public), _dh(spk_b, ek_a.public)]
    if one_time_prekey:
        alice_parts.append(_dh(ek_a, opk_b.public))
        bob_parts.append(_dh(opk_b, ek_a.public))
    alice_key = hkdf(pack(*alice_parts), info=b"X3DH")
    bob_key = hkdf(pack(*bob_parts), info=b"X3DH")
    messages.append(("A", "B", "IK_A, EK_A, prekey ids, AEAD_SK(first message)"))
    return X3DHResult(alice_key, bob_key, True, one_time_prekey, transcript(messages))


# --- double ratchet -----------------------------------------------------------


def _kdf_rk(root: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    out = hkdf(dh_out, salt=root, info=b"ratchet", length=64)
    return out[:32], out[32:]


def _kdf_ck(chain: bytes) -> tuple[bytes, bytes]:
    nxt = hmac.new(chain, b"\x02", hashlib.sha256).digest()
    return nxt, hmac.new(chain, b"\x01", hashlib.sha256).digest()


@dataclass
class _Party:
    """Mutable ratchet state of one party (internal; results are frozen)."""

    group: DHGroup
    rng: random.Random
    dh: DHKeyPair
    remote: int | None
    root: bytes
    send_chain: bytes | None = None
    recv_chain: bytes | None = None
    sent: int = 0
    received: int = 0

    def _new_key(self) -> DHKeyPair:
        return dh_keypair(self.group, seed=self.rng.getrandbits(32))

    def encrypt(self, plaintext: bytes) -> tuple[int, int, bytes]:
        if self.send_chain is None:
            assert self.remote is not None
            self.dh = self._new_key()
            self.root, self.send_chain = _kdf_rk(self.root, _dh(self.dh, self.remote))
            self.sent = 0
        self.send_chain, key = _kdf_ck(self.send_chain)
        header = pack(encode_int(self.dh.public), encode_int(self.sent))
        self.sent += 1
        return self.dh.public, self.sent - 1, seal_box(key, plaintext, header)

    def decrypt(self, public: int, index: int, box: bytes) -> bytes:
        if public != self.remote:
            self.remote = public
            self.root, self.recv_chain = _kdf_rk(self.root, _dh(self.dh, public))
            self.send_chain, self.received = None, 0
        assert self.recv_chain is not None
        while self.received <= index:
            self.recv_chain, key = _kdf_ck(self.recv_chain)
            self.received += 1
        return open_box(key, box)

    def read_own(self, public: int, index: int, box: bytes) -> bytes:
        """Decrypt one of this party's own sent messages from a copied state."""
        if public != self.dh.public or self.send_chain is None:
            raise ValueError("message is not on the copied sending chain")
        while self.sent <= index:
            self.send_chain, key = _kdf_ck(self.send_chain)
            self.sent += 1
        return open_box(key, box)


def _schedule(senders: str) -> str:
    if not isinstance(senders, str) or not senders or set(senders) - {"A", "B"}:
        raise ValueError("senders must be a non-empty string of 'A' and 'B'")
    if senders[0] != "A":
        raise ValueError("Alice sends the first message")
    return senders


def _start(seed: int) -> tuple[_Party, _Party]:
    rng = random.Random(seed)
    group = dh_group(_BITS, seed=rng.getrandbits(32))
    shared = hkdf(encode_int(rng.getrandbits(256)), info=b"X3DH")
    # Bob's signed prekey is his first ratchet key; Alice ratchets on her first send.
    bob_key = dh_keypair(group, seed=rng.getrandbits(32))
    alice_key = dh_keypair(group, seed=rng.getrandbits(32))
    alice = _Party(group, random.Random(rng.getrandbits(32)), alice_key, bob_key.public, shared)
    bob = _Party(group, random.Random(rng.getrandbits(32)), bob_key, None, shared)
    return alice, bob


def _run(
    senders: str, plaintexts: Sequence[bytes] | None, seed: int, steal_before: int | None
) -> tuple[list[RatchetMessage], list[bool], _Party | None, int]:
    _validation.seed(seed)
    senders = _schedule(senders)
    if plaintexts is None:
        plaintexts = [f"message {i} from {s}".encode() for i, s in enumerate(senders)]
    plaintexts = list(plaintexts)
    if len(plaintexts) != len(senders):
        raise ValueError("need one plaintext per sender")
    alice, bob = _start(seed)
    parties = {"A": (alice, bob), "B": (bob, alice)}
    messages: list[RatchetMessage] = []
    ok: list[bool] = []
    stolen = None
    steps = 0
    for i, (who, text) in enumerate(zip(senders, plaintexts, strict=True)):
        _validation.byte_string(text, "plaintext")
        if i == steal_before:
            stolen = copy.deepcopy(alice)
            stolen.rng = random.Random(~seed)  # The thief cannot predict Alice's draws.
        sender, receiver = parties[who]
        steps += sender.send_chain is None
        public, index, box = sender.encrypt(text)
        messages.append(RatchetMessage(i, who, public, index, box, text))
        ok.append(receiver.decrypt(public, index, box) == text)
    return messages, ok, stolen, steps


def double_ratchet(
    senders: str = "AABBBAB",
    plaintexts: Sequence[bytes] | None = None,
    *,
    seed: int = DEFAULT_SEED,
) -> RatchetSession:
    """Exchange messages under the double ratchet, starting from an X3DH secret.

    Parameters
    ----------
    senders : str, default "AABBBAB"
        Who sends each message, ``"A"`` or ``"B"``; Alice sends first.
    plaintexts : sequence of bytes, optional
        One plaintext per message; default ``b"message i from X"``.
    seed : int
        Seeds the group, the initial secret and every ratchet key.

    Returns
    -------
    RatchetSession
        Every message with its header, whether the receiver decrypted it,
        and the number of Diffie-Hellman ratchet steps.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> session = protocols.double_ratchet("AABBA", seed=1)
    >>> all(session.decrypted), session.dh_steps
    (True, 3)
    >>> [m.chain_index for m in session.messages]
    [0, 1, 0, 1, 0]

    References
    ----------
    T. Perrin and M. Marlinspike, "The Double Ratchet algorithm", Signal
    specification, revision 1, 20 November 2016.
    """
    messages, ok, _, steps = _run(senders, plaintexts, seed, None)
    return RatchetSession(tuple(messages), tuple(ok), steps)


def ratchet_compromise(
    senders: str = "AABBBAAB", compromised_at: int = 3, *, seed: int = DEFAULT_SEED
) -> RatchetCompromise:
    """Copy Alice's ratchet state before one message and try to read the rest.

    The attacker sees every ciphertext. With the copied state she can follow
    Alice's current sending chain and Bob's next chain (she holds Alice's
    current private key), but not past Alice's next fresh key: the
    conversation heals. Messages before the copy stay secret because the
    chain keys that produced them were overwritten.

    Parameters
    ----------
    senders : str, default "AABBBAAB"
        Who sends each message; Alice sends first.
    compromised_at : int, default 3
        Index of the first message sent after the copy.
    seed : int
        Seeds the conversation.

    Returns
    -------
    RatchetCompromise
        For each message, whether the attacker can decrypt it.

    Examples
    --------
    >>> from cybersecuritykit import protocols
    >>> protocols.ratchet_compromise("AABBBAAB", 3, seed=1).decryptable
    (False, False, False, True, True, False, False, False)
    """
    _validation.integer(compromised_at, "compromised_at")
    if compromised_at >= len(_schedule(senders)):
        raise ValueError("compromised_at must index a message")
    messages, _, stolen, _ = _run(senders, None, seed, compromised_at)
    assert stolen is not None
    readable = [False] * len(messages)
    for m in messages[compromised_at:]:
        try:
            if m.sender == "B":
                text = stolen.decrypt(m.ratchet_public, m.chain_index, m.ciphertext)
            else:
                text = stolen.read_own(m.ratchet_public, m.chain_index, m.ciphertext)
        except ValueError:
            continue
        readable[m.index] = text == m.plaintext
    return RatchetCompromise(compromised_at, tuple(readable), tuple(senders))
