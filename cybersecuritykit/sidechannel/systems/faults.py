r"""Fault attacks: Boneh-DeMillo-Lipton on RSA-CRT and differential fault analysis (1997).

**RSA-CRT.** A CRT signer computes :math:`s_p = m^{d_p} \bmod p` and
:math:`s_q = m^{d_q} \bmod q` and recombines them. Boneh, DeMillo and Lipton
observed that a single fault in one half, say :math:`s_q`, leaves a signature
:math:`s'` that is still correct modulo :math:`p` but wrong modulo :math:`q`,
so

.. math::

   p = \gcd(s - s', n) = \gcd(s'^{\,e} - m, n),

the second form (Lenstra's) needing only the faulty signature and the message.

**Differential fault analysis.** Biham and Shamir (1997) fed DES faulty
computations and solved for the key from the output differences. On AES the
simplest version (Giraud, 2003) flips one bit of the state just before the
last SubBytes. Ciphertext byte :math:`j` is :math:`C_j = S(y) \oplus K_j` with
:math:`K` the last round key, and the faulty one is
:math:`C'_j = S(y \oplus 2^b) \oplus K_j`, so every guess :math:`k` for
:math:`K_j` must satisfy

.. math::

   \mathrm{HW}\bigl(S^{-1}(C_j \oplus k) \oplus S^{-1}(C'_j \oplus k)\bigr) = 1,

and two or three faults per byte leave a single survivor. Inverting the key
schedule turns the last round key into the master key.
"""

import math
import random
from collections.abc import Callable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import RSAPrivateKey, RSAPublicKey
from cybersecuritykit.sidechannel.core.base import DFAResult, FactorRecoveryResult, FaultyEncryption
from cybersecuritykit.sidechannel.systems.power import _check_key
from cybersecuritykit.sidechannel.utils.statistics import hamming_weight
from cybersecuritykit.symmetric.systems.aes import (
    AES_INV_SBOX,
    AES_SBOX,
    aes_encrypt,
    aes_key_expansion,
    aes_master_key,
)

__all__: list[str] = ["aes_fault_device", "bdl_fault_attack", "dfa_attack", "faulty_crt_signer"]


def faulty_crt_signer(private: RSAPrivateKey, *, seed: int = DEFAULT_SEED) -> Callable[[int], int]:
    """An RSA-CRT signer that suffers one random bit flip in its mod-:math:`q` half.

    Parameters
    ----------
    private : ~cybersecuritykit.protocols.core.base.RSAPrivateKey
        The signer's key.
    seed : int
        Seed of the fault positions.

    Returns
    -------
    collections.abc.Callable
        Maps a message representative in :math:`[0, n)` to a faulty
        signature: correct modulo :math:`p`, wrong modulo :math:`q`.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> key = protocols.rsa_key(61, 53, e=17).private
    >>> s = sidechannel.faulty_crt_signer(key)(42)
    >>> s % 61 == pow(42, key.d, 61), s % 53 == pow(42, key.d, 53)
    (True, False)
    """
    _validation.seed(seed)
    rng = random.Random(seed)
    p, q = private.p, private.q

    def sign(m: int) -> int:
        _validation.integer(m, "message")
        if m >= private.n:
            raise ValueError("message must be smaller than the modulus")
        s_p = pow(m, private.dp, p)
        s_q = (pow(m, private.dq, q) ^ 1 << rng.randrange(q.bit_length() - 1)) % q
        return s_q + q * ((s_p - s_q) * private.q_inv % p)

    return sign


def bdl_fault_attack(
    public: RSAPublicKey, message: int, faulty: int, correct: int | None = None
) -> FactorRecoveryResult:
    """Factor the modulus from one faulty RSA-CRT signature.

    Parameters
    ----------
    public : ~cybersecuritykit.protocols.core.base.RSAPublicKey
        The signer's public key.
    message : int
        The signed message representative.
    faulty : int
        A faulty signature of ``message``.
    correct : int, optional
        A correct signature of the same message; with it the attack uses
        :math:`\\gcd(s - s', n)`, without it Lenstra's :math:`\\gcd(s'^e - m, n)`.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.FactorRecoveryResult

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> keys = protocols.rsa_key(61, 53, e=17)
    >>> s = sidechannel.faulty_crt_signer(keys.private)(42)
    >>> sidechannel.bdl_fault_attack(keys.public, 42, s).factor
    61
    """
    n = public.n
    for value, name in ((message, "message"), (faulty, "faulty")):
        _validation.integer(value, name)
        if value >= n:
            raise ValueError(f"{name} must be smaller than the modulus")
    if correct is None:
        factor, queries = math.gcd(pow(faulty, public.e, n) - message, n), 1
    else:
        _validation.integer(correct, "correct")
        factor, queries = math.gcd(correct - faulty, n), 2
    success = 1 < factor < n
    return FactorRecoveryResult(factor=factor if success else 1, success=success, queries=queries)


def aes_fault_device(
    key: bytes, *, seed: int = DEFAULT_SEED
) -> Callable[[bytes], FaultyEncryption]:
    """An AES-128 device whose last round suffers one random single-bit fault per run.

    Parameters
    ----------
    key : bytes
        The 16-byte key inside the device.
    seed : int
        Seed of the fault positions.

    Returns
    -------
    collections.abc.Callable
        Maps a 16-byte plaintext to a
        :class:`~cybersecuritykit.sidechannel.core.base.FaultyEncryption`: the
        correct ciphertext and one computed with a bit flipped in the input
        of the final SubBytes, so exactly one ciphertext byte differs.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> run = sidechannel.aes_fault_device(bytes(16))(bytes(16))
    >>> sum(a != b for a, b in zip(run.ciphertext, run.faulty))
    1
    """
    _check_key(key)
    _validation.seed(seed)
    rng = random.Random(seed)
    last = aes_key_expansion(key)[10]

    def encrypt(plaintext: bytes) -> FaultyEncryption:
        _validation.byte_string(plaintext, "plaintext")
        if len(plaintext) != 16:
            raise ValueError("plaintext must be one 16-byte block")
        c = aes_encrypt(plaintext, key)
        j, b = rng.randrange(16), rng.randrange(8)
        # The final round has no MixColumns, so a fault in one state byte
        # reaches exactly one ciphertext byte; work in output coordinates.
        y = AES_INV_SBOX[c[j] ^ last[j]]
        faulty = bytearray(c)
        faulty[j] = AES_SBOX[y ^ 1 << b] ^ last[j]
        return FaultyEncryption(plaintext=plaintext, ciphertext=c, faulty=bytes(faulty))

    return encrypt


def dfa_attack(encryptions: Sequence[FaultyEncryption]) -> DFAResult:
    """Recover an AES-128 key from correct and faulty ciphertext pairs.

    Parameters
    ----------
    encryptions : sequence of ~cybersecuritykit.sidechannel.core.base.FaultyEncryption
        Outputs of :func:`aes_fault_device`. Pairs that differ in no byte, or
        in more than one, are ignored.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.DFAResult
        ``key`` is set once every last-round-key byte has one candidate left.

    Examples
    --------
    >>> from cybersecuritykit import sidechannel
    >>> device = sidechannel.aes_fault_device(bytes(range(16)))
    >>> runs = [device(bytes([i]) * 16) for i in range(120)]
    >>> sidechannel.dfa_attack(runs).key == bytes(range(16))
    True
    """
    candidates = [set(range(256)) for _ in range(16)]
    for run in encryptions:
        diff = [j for j in range(16) if run.ciphertext[j] != run.faulty[j]]
        if len(diff) != 1:
            continue
        j = diff[0]
        c, f = run.ciphertext[j], run.faulty[j]
        candidates[j] = {
            k
            for k in candidates[j]
            if hamming_weight(AES_INV_SBOX[c ^ k] ^ AES_INV_SBOX[f ^ k]) == 1
        }
    survivors = tuple(tuple(sorted(c)) for c in candidates)
    key = None
    if all(len(c) == 1 for c in survivors):
        key = aes_master_key(bytes(c[0] for c in survivors), 10)
    return DFAResult(key=key, candidates=survivors, faults=len(encryptions))
