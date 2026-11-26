"""Frozen result dataclasses for :mod:`cybersecuritykit.auth`."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

__all__ = [
    "Assertion",
    "Authenticator",
    "BiometricScores",
    "CHAPExchange",
    "CrackResult",
    "DriftResult",
    "EqualErrorRate",
    "ErrorRates",
    "GuessingMetrics",
    "HoneywordAttack",
    "LamportServer",
    "LamportVerification",
    "MemoryHardHash",
    "PCFGGuesses",
    "PCFGModel",
    "PasswordFile",
    "PasswordRecord",
    "PhishingOutcome",
    "RSAKeyPair",
    "RainbowLookup",
    "RainbowTable",
    "SlowHash",
    "SweetwordSet",
    "TradeoffCost",
    "WebAuthnCredential",
    "ZipfFit",
]


def _freeze(result: object, *names: str) -> None:
    """Replace dict fields of a frozen result with read-only views of copies."""
    for name in names:
        object.__setattr__(result, name, MappingProxyType(dict(getattr(result, name))))


@dataclass(frozen=True)
class PasswordRecord:
    """One line of a password file: who, the salt, and the stored hash.

    Attributes
    ----------
    user : str
        The account name.
    salt : bytes
        The random salt, empty for an unsalted file.
    digest : bytes
        SHA-256 of ``salt + password``, iterated ``rounds`` times.
    """

    user: str
    salt: bytes
    digest: bytes


@dataclass(frozen=True)
class PasswordFile:
    """A toy ``/etc/passwd``: one record per user, hashed the same way.

    Attributes
    ----------
    records : tuple of PasswordRecord
        One record per user, in the order the users were given.
    salt_bits : int
        Bits of salt per record; 0 for an unsalted file, 12 in Morris and Thompson's.
    rounds : int
        How many times the hash is applied; each guess costs this many hashes.
    """

    records: tuple[PasswordRecord, ...]
    salt_bits: int
    rounds: int

    @property
    def distinct_salts(self) -> int:
        """How many different salts appear; a guess must be hashed once per salt."""
        return len({record.salt for record in self.records})


@dataclass(frozen=True)
class CrackResult:
    """Outcome of an offline guessing attack on stored credentials.

    Attributes
    ----------
    cracked : mapping of str to str
        Each cracked user mapped to the password found.
    guess_numbers : mapping of str to int
        Each cracked user mapped to the 1-based guess that found it.
    guesses : int
        Candidate passwords tried.
    hashes : int
        Hash evaluations spent; with salts, one guess costs one hash per salt.
    total : int
        Users attacked.
    """

    cracked: Mapping[str, str]
    guess_numbers: Mapping[str, int]
    guesses: int
    hashes: int
    total: int

    def __post_init__(self) -> None:
        _freeze(self, "cracked", "guess_numbers")

    @property
    def fraction(self) -> float:
        """Fraction of users cracked."""
        return len(self.cracked) / self.total if self.total else 0.0


@dataclass(frozen=True)
class SlowHash:
    """A deliberately slow, bcrypt-style password hash.

    Attributes
    ----------
    digest : bytes
        The 32-byte output.
    cost : int
        The cost parameter: the key schedule runs ``2**cost`` times.
    work : int
        SHA-256 evaluations spent, ``2**(cost + 1) + 2``.
    """

    digest: bytes
    cost: int
    work: int


@dataclass(frozen=True)
class MemoryHardHash:
    """A memory-hard hash in the style of Argon2i.

    Attributes
    ----------
    digest : bytes
        The 32-byte output, the hash of the last block.
    memory_blocks : int
        Blocks filled; the honest evaluation keeps them all in memory.
    references : tuple of int
        For each block ``j``, the earlier block it mixes in (``-1`` for the first two).
    """

    digest: bytes
    memory_blocks: int
    references: tuple[int, ...]


@dataclass(frozen=True)
class TradeoffCost:
    """Price of evaluating a memory-hard hash while storing only some blocks.

    Attributes
    ----------
    memory_blocks : int
        Blocks the honest evaluation stores.
    stored_blocks : int
        Blocks the attacker keeps.
    hashes : int
        Block computations the attacker needs, recomputations included.
    """

    memory_blocks: int
    stored_blocks: int
    hashes: int

    @property
    def memory_fraction(self) -> float:
        """Stored blocks as a fraction of the honest memory."""
        return self.stored_blocks / self.memory_blocks

    @property
    def penalty(self) -> float:
        """Attacker work divided by honest work."""
        return self.hashes / self.memory_blocks


@dataclass(frozen=True)
class RainbowTable:
    """Oechslin's rainbow table over all strings of one length.

    Attributes
    ----------
    endpoints : mapping of str to str
        Each chain's last password mapped to its first; merged chains keep one start.
    length : int
        Length of every password in the space.
    alphabet : str
        The characters passwords are drawn from.
    chain_length : int
        Hash-and-reduce steps per chain.
    chains : int
        Chains computed, before merged endpoints were dropped.
    """

    endpoints: Mapping[str, str]
    length: int
    alphabet: str
    chain_length: int
    chains: int

    def __post_init__(self) -> None:
        _freeze(self, "endpoints")

    @property
    def space(self) -> int:
        """Size of the password space, ``len(alphabet) ** length``."""
        return int(len(self.alphabet) ** self.length)


@dataclass(frozen=True)
class RainbowLookup:
    """Outcome of looking one hash up in a rainbow table.

    Attributes
    ----------
    password : str or None
        The preimage found, or ``None``.
    hashes : int
        Hash evaluations spent, false alarms included.
    false_alarms : int
        Endpoint matches whose chain did not contain the hash.
    """

    password: str | None
    hashes: int
    false_alarms: int


@dataclass(frozen=True)
class PCFGModel:
    """Weir's probabilistic context-free grammar learned from a training corpus.

    Attributes
    ----------
    structures : tuple of tuple
        Each base structure, as a tuple of segment labels such as ``("L5", "D2")``,
        paired with its probability, most probable first.
    terminals : mapping of str to tuple of tuple
        Each segment label mapped to its ``(string, probability)`` pairs, most probable first.
    """

    structures: tuple[tuple[tuple[str, ...], float], ...]
    terminals: Mapping[str, tuple[tuple[str, float], ...]]

    def __post_init__(self) -> None:
        _freeze(self, "terminals")


@dataclass(frozen=True)
class PCFGGuesses:
    """Guesses emitted by a grammar in order of decreasing probability.

    Attributes
    ----------
    guesses : tuple of str
        The candidate passwords, most probable first.
    probabilities : tuple of float
        The grammar's probability of each guess.
    """

    guesses: tuple[str, ...]
    probabilities: tuple[float, ...]


@dataclass(frozen=True)
class GuessingMetrics:
    """Bonneau's guessing metrics of a password distribution, all in bits.

    Attributes
    ----------
    shannon : float
        Shannon entropy :math:`H_1`.
    min_entropy : float
        :math:`H_\\infty = -\\log_2 p_1`, the attacker's first guess.
    success_rate : float
        :math:`\\tilde\\lambda_\\beta`, the bits needed to match ``beta`` guesses per account.
    guesswork : float
        :math:`\\tilde G_\\alpha`, the bits needed to break a fraction ``alpha`` of accounts.
    alpha : float
        Fraction of accounts the guesswork targets.
    beta : int
        Guesses allowed per account for the success rate.
    samples : int
        Passwords in the sample.
    """

    shannon: float
    min_entropy: float
    success_rate: float
    guesswork: float
    alpha: float
    beta: int
    samples: int


@dataclass(frozen=True)
class ZipfFit:
    """A least-squares fit of :math:`f_r = C / r^s` to a rank-frequency curve.

    Attributes
    ----------
    exponent : float
        The Zipf exponent :math:`s`.
    constant : float
        The constant :math:`C`, the fitted frequency at rank 1.
    r_squared : float
        Coefficient of determination of the fit in log-log space.
    ranks : int
        Ranks used in the fit.
    """

    exponent: float
    constant: float
    r_squared: float
    ranks: int


@dataclass(frozen=True)
class LamportServer:
    """The server's state in Lamport's hash-chain scheme.

    Attributes
    ----------
    last : bytes
        The last accepted value of the chain: the next one must hash to it.
    remaining : int
        One-time passwords left in the chain.
    """

    last: bytes
    remaining: int


@dataclass(frozen=True)
class LamportVerification:
    """Outcome of one Lamport login.

    Attributes
    ----------
    accepted : bool
        Whether the value hashed to the stored one.
    server : LamportServer
        The server's state after the attempt, advanced only on success.
    """

    accepted: bool
    server: LamportServer


@dataclass(frozen=True)
class CHAPExchange:
    """One CHAP exchange as seen by an eavesdropper on the link.

    Attributes
    ----------
    user : str
        The peer's name, sent in the clear.
    identifier : int
        The one-byte identifier of the exchange.
    challenge : bytes
        The authenticator's random challenge.
    response : bytes
        ``MD5(identifier || secret || challenge)``.
    """

    user: str
    identifier: int
    challenge: bytes
    response: bytes


@dataclass(frozen=True)
class DriftResult:
    """Daily TOTP logins from a token whose clock drifts.

    Attributes
    ----------
    days : tuple of int
        The day of each login.
    skew : tuple of int
        How many time steps the token is ahead of the server at each login.
    accepted : tuple of bool
        Whether the server accepted each login.
    resync : bool
        Whether the server re-centred its window on the last accepted step.
    """

    days: tuple[int, ...]
    skew: tuple[int, ...]
    accepted: tuple[bool, ...]
    resync: bool


@dataclass(frozen=True)
class SweetwordSet:
    """The sweetwords stored for one account: the password among its honeywords.

    Attributes
    ----------
    sweetwords : tuple of str
        ``k`` distinct candidates; only the honeychecker knows which is real.
    index : int
        Position of the real password, held by the honeychecker.
    """

    sweetwords: tuple[str, ...]
    index: int


@dataclass(frozen=True)
class HoneywordAttack:
    """An attacker who stole a sweetword file and tries one login per account.

    Attributes
    ----------
    accounts : int
        Accounts attacked.
    successes : int
        Logins with the real password.
    alarms : int
        Logins with a honeyword, each one raising an alarm.
    k : int
        Sweetwords per account.
    """

    accounts: int
    successes: int
    alarms: int
    k: int

    @property
    def detection_rate(self) -> float:
        """Fraction of attempts that raised an alarm."""
        return self.alarms / self.accounts


@dataclass(frozen=True)
class BiometricScores:
    """Fractional Hamming distances from simulated iris-code comparisons.

    Attributes
    ----------
    genuine : tuple of float
        Distances between two codes of the same eye.
    impostor : tuple of float
        Distances between codes of different eyes.
    """

    genuine: tuple[float, ...]
    impostor: tuple[float, ...]


@dataclass(frozen=True)
class ErrorRates:
    """False accept and false reject rates at each decision threshold.

    Attributes
    ----------
    thresholds : tuple of float
        A comparison matches when its distance is at most the threshold.
    far : tuple of float
        Fraction of impostor comparisons accepted at each threshold.
    frr : tuple of float
        Fraction of genuine comparisons rejected at each threshold.
    """

    thresholds: tuple[float, ...]
    far: tuple[float, ...]
    frr: tuple[float, ...]


@dataclass(frozen=True)
class EqualErrorRate:
    """The threshold where false accepts and false rejects balance.

    Attributes
    ----------
    threshold : float
        The observed distance that minimizes ``|far - frr|``.
    far : float
        False accept rate there.
    frr : float
        False reject rate there.
    """

    threshold: float
    far: float
    frr: float


@dataclass(frozen=True)
class RSAKeyPair:
    """A toy RSA key pair.

    Attributes
    ----------
    n : int
        The modulus, a product of two primes.
    e : int
        The public exponent.
    d : int
        The private exponent.
    """

    n: int
    e: int
    d: int


@dataclass(frozen=True)
class WebAuthnCredential:
    """The public half of a WebAuthn credential, as the relying party stores it.

    Attributes
    ----------
    rp_id : str
        The relying party's domain the credential is scoped to.
    credential_id : bytes
        A random handle the authenticator uses to find the key.
    n : int
        RSA modulus of the credential's public key.
    e : int
        RSA public exponent.
    """

    rp_id: str
    credential_id: bytes
    n: int
    e: int


@dataclass(frozen=True)
class Authenticator:
    """A toy authenticator holding one credential and its private key.

    Attributes
    ----------
    credential : WebAuthnCredential
        The registered credential.
    key : RSAKeyPair
        The key pair; the private exponent never leaves the authenticator.
    """

    credential: WebAuthnCredential
    key: RSAKeyPair


@dataclass(frozen=True)
class Assertion:
    """A signed WebAuthn assertion.

    Attributes
    ----------
    origin : str
        The origin the browser saw, written into the signed client data.
    challenge : bytes
        The challenge the page supplied.
    rp_id_hash : bytes
        SHA-256 of the relying party ID the authenticator used.
    signature : int
        Signature over ``rp_id_hash`` and the hash of the client data.
    """

    origin: str
    challenge: bytes
    rp_id_hash: bytes
    signature: int


@dataclass(frozen=True)
class PhishingOutcome:
    """A simulated phishing campaign against two second factors.

    Attributes
    ----------
    users : int
        Users who received the lure.
    fooled : int
        Users who entered their credentials on the phishing origin.
    totp_takeovers : int
        Accounts taken over by relaying the password and a TOTP code in real time.
    webauthn_takeovers : int
        Accounts taken over by relaying a WebAuthn assertion.
    """

    users: int
    fooled: int
    totp_takeovers: int
    webauthn_takeovers: int
