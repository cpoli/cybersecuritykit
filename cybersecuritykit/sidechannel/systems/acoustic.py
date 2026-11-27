r"""Acoustic cryptanalysis of RSA (Genkin, Shamir and Tromer, 2014).

A laptop's voltage regulator whines at frequencies that follow the CPU's
load, and a phone's microphone picks it up. GnuPG decrypted with CRT and
multiplied by :math:`c \bmod q` throughout the exponentiation, so the sound
depended on that one number. Genkin, Shamir and Tromer chose ciphertexts that
made it extreme. Knowing the top bits of :math:`q`, they sent

.. math::

   g = (\text{known prefix} \,\|\, 0 \,\|\, 1 1 \cdots 1).

If the next bit of :math:`q` is 1 then :math:`g < q` and :math:`c \bmod q = g`
keeps all those ones; if it is 0 then :math:`c \bmod q = g - q` is a short,
random-looking number. The two cases sound different, and :math:`q` falls
out one bit per chosen ciphertext.

The device here reduces the acoustics to a single number per decryption: a
dominant frequency that drops linearly with the Hamming weight of
:math:`c \bmod q`, plus Gaussian noise. The attacker calibrates that line
with two ciphertexts whose residue she knows.
"""

import random
import statistics
from collections.abc import Callable

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.protocols.core.base import RSAPrivateKey, RSAPublicKey
from cybersecuritykit.sidechannel.core.base import FactorRecoveryResult
from cybersecuritykit.sidechannel.utils.noise import check_noise, jitter

__all__: list[str] = ["acoustic_attack", "acoustic_decryption_device"]

_BASE_TONE = 35.0
_TONE_PER_BIT = 0.05


def acoustic_decryption_device(
    private: RSAPrivateKey, *, noise: float = 0.2, seed: int = DEFAULT_SEED
) -> Callable[[int], float]:
    """A simulated laptop whose decryption sound depends on :math:`c \\bmod q`.

    Parameters
    ----------
    private : ~cybersecuritykit.protocols.core.base.RSAPrivateKey
        The victim's key.
    noise : float, default 0.2
        Standard deviation of the measured frequency, in kHz.
    seed : int
        Seed of the noise.

    Returns
    -------
    collections.abc.Callable
        Maps a ciphertext in :math:`[0, n)` to the dominant frequency (kHz)
        heard while decrypting it: :math:`35 - 0.05\\,\\mathrm{HW}(c \\bmod q)`
        plus noise.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> device = sidechannel.acoustic_decryption_device(
    ...     protocols.rsa_key(61, 53, e=17).private, noise=0
    ... )
    >>> round(device(52), 2)
    34.85
    """
    if not isinstance(private, RSAPrivateKey):
        raise TypeError("private must be an RSAPrivateKey")
    check_noise(noise)
    _validation.seed(seed)
    rng = random.Random(seed)

    def listen(c: int) -> float:
        _validation.integer(c, "ciphertext")
        if c >= private.n:
            raise ValueError("ciphertext must be less than n")
        pow(c % private.p, private.dp, private.p)
        pow(c % private.q, private.dq, private.q)
        return _BASE_TONE - _TONE_PER_BIT * (c % private.q).bit_count() + jitter(rng, noise)

    return listen


def acoustic_attack(
    public: RSAPublicKey,
    device: Callable[[int], float],
    *,
    bits: int | None = None,
    repeats: int = 16,
) -> FactorRecoveryResult:
    """Recover the prime :math:`q` bit by bit from adaptively chosen ciphertexts.

    Parameters
    ----------
    public : ~cybersecuritykit.protocols.core.base.RSAPublicKey
        The victim's public key.
    device : collections.abc.Callable
        A listening device such as :func:`acoustic_decryption_device`.
    bits : int, optional
        Bit length of :math:`q`, at least 2; by default the larger half of
        the modulus length, as for balanced keys.
    repeats : int, default 16
        Recordings averaged per ciphertext.

    Returns
    -------
    ~cybersecuritykit.sidechannel.core.base.FactorRecoveryResult
        The margins are the estimated Hamming weight minus the midpoint
        between the two hypotheses, in bits, for each bit below the top.

    Examples
    --------
    >>> from cybersecuritykit import protocols, sidechannel
    >>> keys = protocols.rsa_keygen(64, seed=1)
    >>> device = sidechannel.acoustic_decryption_device(keys.private, seed=2)
    >>> result = sidechannel.acoustic_attack(keys.public, device)
    >>> result.success, result.factor == keys.private.q
    (True, True)
    """
    if not isinstance(public, RSAPublicKey):
        raise TypeError("public must be an RSAPublicKey")
    n = public.n
    if bits is None:
        bits = n.bit_length() - n.bit_length() // 2
    _validation.integer(bits, "bits", minimum=2)
    _validation.integer(repeats, "repeats", minimum=1)
    queries = 0

    def tone(c: int) -> float:
        nonlocal queries
        queries += repeats
        return statistics.fmean(device(c) for _ in range(repeats))

    # Both calibration ciphertexts are below q, so their residue is themselves.
    low, high = 1, (1 << (bits - 1)) - 1
    t_low, t_high = tone(low), tone(high)
    slope = (t_high - t_low) / (high.bit_count() - low.bit_count()) if bits > 2 else -1.0

    q, margins = 1, []
    for i in range(1, bits - 1):
        tail = bits - i - 1
        g = ((q << 1) << tail) | ((1 << tail) - 1)
        weight = low.bit_count() + (tone(g) - t_low) / slope
        expected_one, expected_zero = g.bit_count(), tail / 2
        margin = weight - (expected_one + expected_zero) / 2
        margins.append(margin)
        q = (q << 1) | (margin > 0)
    q = (q << 1) | 1  # q is odd
    success = 1 < q < n and n % q == 0
    return FactorRecoveryResult(
        factor=q if success else 1, success=success, queries=queries, margins=tuple(margins)
    )
