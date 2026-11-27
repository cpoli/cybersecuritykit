"""Frozen result dataclasses for :mod:`cybersecuritykit.symmetric`."""

from collections.abc import Callable
from dataclasses import dataclass

__all__: list[str] = [
    "AvalancheResult",
    "BlockCipher",
    "CBCMACForgery",
    "FMSResult",
    "GCMCiphertext",
    "GCMForgery",
    "HellmanResult",
    "HellmanTables",
    "KeyRecoveryResult",
    "LinearComplexityResult",
    "LubyRackoffResult",
    "MeetInTheMiddleResult",
    "PaddingOracleResult",
    "SlideAttackResult",
    "SquareAttackResult",
    "Sweet32Result",
    "WEPPacket",
]


@dataclass(frozen=True)
class BlockCipher:
    """A keyed block cipher seen as a pair of permutations on ``block_size`` bytes.

    This is the stable interface the modes of operation, the MAC and the
    attacks in this package consume, and the one other subpackages import.
    Build one with :func:`~cybersecuritykit.symmetric.systems.aes.aes_cipher`,
    :func:`~cybersecuritykit.symmetric.systems.des.des_cipher`,
    :func:`~cybersecuritykit.symmetric.systems.spn.spn_cipher` or
    :func:`~cybersecuritykit.symmetric.systems.feistel.feistel_cipher`.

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


@dataclass(frozen=True)
class HellmanTables:
    """Precomputed Hellman chains for one chosen plaintext.

    Attributes
    ----------
    key_bits : int
        Size :math:`k` of the key space :math:`\\{0, \\dots, 2^k - 1\\}`.
    plaintext : int
        The fixed 16-bit chosen plaintext :math:`P_0`.
    chain_length : int
        Steps :math:`t` per chain.
    tables : tuple of tuple of tuple of int
        For each table, its ``(endpoint, start)`` pairs; only these are stored.
    coverage : float
        Fraction of the key space visited while building the chains.
    """

    key_bits: int
    plaintext: int
    chain_length: int
    tables: tuple[tuple[tuple[int, int], ...], ...]
    coverage: float


@dataclass(frozen=True)
class HellmanResult:
    """Outcome of one Hellman table lookup.

    Attributes
    ----------
    key : int or None
        A key mapping the chosen plaintext to the ciphertext, or ``None``.
    encryptions : int
        Encryptions spent in the online phase.
    false_alarms : int
        Endpoint matches whose chain did not contain the key.
    """

    key: int | None
    encryptions: int
    false_alarms: int


@dataclass(frozen=True)
class MeetInTheMiddleResult:
    """Outcome of the meet-in-the-middle attack on double encryption.

    Attributes
    ----------
    keys : tuple of tuple of int
        Every key pair :math:`(K_1, K_2)` consistent with all the given pairs.
    candidates : int
        Pairs that matched on the first plaintext, before the other checks.
    encryptions : int
        Single encryptions and decryptions performed: :math:`2 \\cdot 2^k`.
    """

    keys: tuple[tuple[int, int], ...]
    candidates: int
    encryptions: int


@dataclass(frozen=True)
class KeyRecoveryResult:
    """Partial last-round key recovery by differential or linear cryptanalysis.

    Attributes
    ----------
    partial_key : int
        The best candidate for the targeted last-round key bits, in place
        within the 16-bit word (untargeted bits are zero).
    scores : tuple of float
        Score of each of the 256 candidates, indexed by the two targeted
        nibbles ``(high << 4) | low``: the count of right pairs for the
        differential attack, the absolute bias for the linear one.
    samples : int
        Chosen-plaintext pairs or known plaintexts used.
    """

    partial_key: int
    scores: tuple[float, ...]
    samples: int


@dataclass(frozen=True)
class CBCMACForgery:
    """A forged message and the CBC-MAC tag it will verify under.

    Attributes
    ----------
    message : bytes
        A message the MAC holder never tagged.
    tag : bytes
        Its valid tag.
    """

    message: bytes
    tag: bytes


@dataclass(frozen=True)
class SquareAttackResult:
    """Outcome of the Square (integral) attack on 4-round AES-128.

    Attributes
    ----------
    key : bytes or None
        The recovered 16-byte master key, or ``None`` if any byte stayed ambiguous.
    round_key : bytes or None
        The recovered last round key.
    candidates : tuple of int
        Surviving guesses for each of the 16 last-round key bytes.
    delta_sets : int
        Sets of 256 chosen plaintexts used.
    """

    key: bytes | None
    round_key: bytes | None
    candidates: tuple[int, ...]
    delta_sets: int


@dataclass(frozen=True)
class WEPPacket:
    """A simulated WEP frame: the IV in the clear and the RC4-encrypted body.

    Attributes
    ----------
    iv : bytes
        The 3-byte initialization vector, prepended to the root key.
    ciphertext : bytes
        RC4 encryption of the payload followed by its CRC-32 ICV.
    """

    iv: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class FMSResult:
    """Outcome of the Fluhrer-Mantin-Shamir attack on WEP.

    Attributes
    ----------
    key : bytes
        The recovered root key, one byte per position.
    votes : tuple of int
        Votes for the winning value at each key position.
    packets : int
        Packets examined.
    """

    key: bytes
    votes: tuple[int, ...]
    packets: int


@dataclass(frozen=True)
class PaddingOracleResult:
    """Outcome of Vaudenay's CBC padding oracle attack.

    Attributes
    ----------
    plaintext : bytes
        The recovered plaintext with its padding removed.
    queries : int
        Oracle queries spent.
    """

    plaintext: bytes
    queries: int


@dataclass(frozen=True)
class GCMCiphertext:
    """An AES-GCM output.

    Attributes
    ----------
    ciphertext : bytes
        CTR-mode ciphertext, as long as the plaintext.
    tag : bytes
        The 16-byte authentication tag.
    """

    ciphertext: bytes
    tag: bytes


@dataclass(frozen=True)
class GCMForgery:
    """Joux's forbidden attack: the recovered hash key and a forged message.

    Attributes
    ----------
    hash_key : bytes
        The GHASH key :math:`H = E_K(0^{128})`.
    ciphertext : bytes
        The forged ciphertext.
    tag : bytes
        A tag that verifies for it under the repeated nonce.
    """

    hash_key: bytes
    ciphertext: bytes
    tag: bytes


@dataclass(frozen=True)
class Sweet32Result:
    """Outcome of the birthday attack on CBC with a short block.

    Attributes
    ----------
    blocks : int
        Ciphertext blocks observed.
    collisions : int
        Pairs of equal ciphertext blocks.
    expected_collisions : float
        The birthday estimate :math:`N(N-1)/2^{n+1}`.
    secret : bytes or None
        The secret block recovered from a collision, or ``None``.
    """

    blocks: int
    collisions: int
    expected_collisions: float
    secret: bytes | None
