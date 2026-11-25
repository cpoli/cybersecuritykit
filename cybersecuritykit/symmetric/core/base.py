"""Frozen result dataclasses for :mod:`cybersecuritykit.symmetric`."""

from collections.abc import Callable
from dataclasses import dataclass

__all__: list[str] = [
    "AvalancheResult",
    "BlockCipher",
    "LinearComplexityResult",
    "LubyRackoffResult",
    "SlideAttackResult",
]


@dataclass(frozen=True)
class BlockCipher:
    """A keyed block cipher seen as a pair of permutations on ``block_size`` bytes.

    This is the stable interface the modes of operation, the MAC and the
    attacks in this package consume, and the one other subpackages import.
    Build one with :func:`~cybersecuritykit.symmetric.aes_cipher`,
    :func:`~cybersecuritykit.symmetric.des_cipher`,
    :func:`~cybersecuritykit.symmetric.spn_cipher` or
    :func:`~cybersecuritykit.symmetric.feistel_cipher`.

    Attributes
    ----------
    name : str
        Human-readable name, such as ``"AES-128"``.
    block_size : int
        Block length in bytes.
    encrypt : callable
        Maps a ``block_size``-byte ``bytes`` block to its ciphertext block.
    decrypt : callable
        The inverse of ``encrypt``.
    """

    name: str
    block_size: int
    encrypt: Callable[[bytes], bytes]
    decrypt: Callable[[bytes], bytes]


@dataclass(frozen=True)
class AvalancheResult:
    """How often flipping each input bit flips each output bit.

    Attributes
    ----------
    block_bits : int
        Block width :math:`n`.
    samples : int
        Random inputs tried per input bit.
    flip_probability : tuple of tuple of float
        Entry ``[i][j]`` is the fraction of samples in which flipping input
        bit ``i`` flipped output bit ``j`` (bit 0 is the most significant).
    mean_flipped : float
        Average number of output bits flipped by a one-bit input change;
        :math:`n/2` for an ideal cipher.
    """

    block_bits: int
    samples: int
    flip_probability: tuple[tuple[float, ...], ...]
    mean_flipped: float


@dataclass(frozen=True)
class LinearComplexityResult:
    """The shortest LFSR found by Berlekamp-Massey.

    Attributes
    ----------
    linear_complexity : int
        Length :math:`L` of the shortest generating register.
    connection : tuple of int
        Coefficients :math:`1, c_1, \\dots, c_L` of :math:`C(x)`.
    profile : tuple of int
        Linear complexity of each prefix of the sequence.
    """

    linear_complexity: int
    connection: tuple[int, ...]
    profile: tuple[int, ...]


@dataclass(frozen=True)
class LubyRackoffResult:
    """Acceptance rates of the two-query Feistel distinguisher.

    Attributes
    ----------
    rounds : int
        Feistel rounds with independent random round functions.
    half_bits : int
        Half-block width :math:`h`.
    trials : int
        Trials in each world.
    feistel_accepts : int
        Trials in which the Feistel network was flagged.
    random_accepts : int
        Trials in which a random permutation was flagged.
    advantage : float
        ``(feistel_accepts - random_accepts) / trials``.
    """

    rounds: int
    half_bits: int
    trials: int
    feistel_accepts: int
    random_accepts: int
    advantage: float


@dataclass(frozen=True)
class SlideAttackResult:
    """Outcome of the slide attack.

    Attributes
    ----------
    key : int or None
        The round key with the most slid-pair votes, or ``None``.
    slid_pairs : int
        Candidate pairs that passed every slid-pair check.
    known_plaintexts : int
        Known plaintext-ciphertext pairs used.
    """

    key: int | None
    slid_pairs: int
    known_plaintexts: int
