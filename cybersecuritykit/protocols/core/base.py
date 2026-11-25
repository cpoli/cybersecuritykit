"""Frozen result dataclasses for :mod:`cybersecuritykit.protocols`."""

from __future__ import annotations

from dataclasses import dataclass

__all__: list[str] = [
    "APRequest",
    "Atom",
    "BANFormula",
    "BANResult",
    "BleichenbacherResult",
    "DHGroup",
    "DHKeyPair",
    "DictionaryAttackResult",
    "DiscreteLogResult",
    "DolevYaoResult",
    "EKEResult",
    "Encrypted",
    "KRACKResult",
    "KerberosLogin",
    "KerberosRealm",
    "KerberosTicket",
    "KerberosVerdict",
    "LogjamResult",
    "LoweAttackResult",
    "MITMResult",
    "ModelCheckResult",
    "NSRun",
    "NegotiationResult",
    "Pair",
    "PrivateKey",
    "ProtocolMessage",
    "PublicKey",
    "RSAKeyPair",
    "RSAPrivateKey",
    "RSAPublicKey",
    "RatchetCompromise",
    "RatchetMessage",
    "RatchetSession",
    "ReflectionResult",
    "RenegotiationResult",
    "ReplayResult",
    "SigmaResult",
    "TLS13Result",
    "Term",
    "X3DHResult",
]


@dataclass(frozen=True)
class ProtocolMessage:
    """One message of a simulated protocol run, as a sequence chart draws it.

    ``sender`` and ``receiver`` are role names such as ``"A"``, ``"S"`` or
    ``"M"`` (the attacker); ``label`` is the message in the usual
    Alice-and-Bob notation, for example ``"{Na, A}pk(B)"``.
    """

    step: int
    sender: str
    receiver: str
    label: str


# --- toy RSA ------------------------------------------------------------------


@dataclass(frozen=True)
class RSAPublicKey:
    """Toy RSA public key :math:`(n, e)`."""

    n: int
    e: int

    @property
    def bits(self) -> int:
        """Bit length of the modulus."""
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        """Length :math:`k` of the modulus in bytes, as PKCS #1 counts it."""
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True)
class RSAPrivateKey:
    """Toy RSA private key with its primes and CRT exponents.

    ``dp = d mod (p - 1)``, ``dq = d mod (q - 1)`` and ``q_inv = q^-1 mod p``
    are the values a Chinese-remainder decryption uses (PKCS #1, RFC 8017).
    """

    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    q_inv: int

    @property
    def public(self) -> RSAPublicKey:
        """The matching public key."""
        return RSAPublicKey(self.n, self.e)


@dataclass(frozen=True)
class RSAKeyPair:
    """A toy RSA key pair."""

    public: RSAPublicKey
    private: RSAPrivateKey


@dataclass(frozen=True)
class BleichenbacherResult:
    """Outcome of Bleichenbacher's adaptive chosen-ciphertext attack.

    ``interval_bits`` holds :math:`\\log_2` of the total width of the
    candidate intervals after each narrowing step, so it falls to 0 when
    the plaintext is pinned down.
    """

    success: bool
    plaintext: int | None
    message: bytes | None
    queries: int
    iterations: int
    interval_bits: tuple[float, ...]


# --- toy Diffie-Hellman -------------------------------------------------------


@dataclass(frozen=True)
class DHGroup:
    """Prime-order subgroup of :math:`\\mathbb{Z}_p^*` for a safe prime :math:`p = 2q + 1`.

    ``g`` generates the subgroup of order ``q``.
    """

    p: int
    q: int
    g: int

    @property
    def bits(self) -> int:
        """Bit length of the modulus :math:`p`."""
        return self.p.bit_length()


@dataclass(frozen=True)
class DHKeyPair:
    """A Diffie-Hellman key pair: secret exponent and public value :math:`g^x \\bmod p`."""

    group: DHGroup
    private: int
    public: int


@dataclass(frozen=True)
class MITMResult:
    """A Diffie-Hellman exchange with Mallory in the middle.

    ``alice_secret`` and ``bob_secret`` are what each honest party computed;
    ``mallory_secrets`` are the secrets Mallory shares with Alice and with
    Bob. ``detected`` is true when signed public values exposed the swap.
    """

    alice_secret: int
    bob_secret: int
    mallory_secrets: tuple[int, int]
    detected: bool
    transcript: tuple[ProtocolMessage, ...]

    @property
    def compromised(self) -> bool:
        """True when the swap went unnoticed and Mallory holds both secrets."""
        return not self.detected and (self.alice_secret, self.bob_secret) == self.mallory_secrets


@dataclass(frozen=True)
class DiscreteLogResult:
    """A bounded baby-step giant-step search for :math:`x` with :math:`g^x = h`."""

    exponent: int | None
    steps: int
    budget: int

    @property
    def success(self) -> bool:
        """True when the exponent was found within the budget."""
        return self.exponent is not None


# --- Needham-Schroeder and replay ---------------------------------------------


@dataclass(frozen=True)
class NSRun:
    """A Needham-Schroeder shared-key run through the server S.

    The toy simulator sees everything, so the long-term keys ``alice_key``
    and ``bob_key`` (shared with S) are recorded too. ``ticket`` is
    :math:`\\{K_{ab}, A\\}_{K_{bs}}`, with a timestamp inside when
    ``timestamp`` is not ``None`` (the Denning-Sacco fix).
    """

    alice_key: bytes
    bob_key: bytes
    session_key: bytes
    ticket: bytes
    timestamp: int | None
    completed: bool
    transcript: tuple[ProtocolMessage, ...]


@dataclass(frozen=True)
class ReplayResult:
    """Bob's verdict on a replayed ticket."""

    accepted: bool
    reason: str
    transcript: tuple[ProtocolMessage, ...]


# --- Dolev-Yao terms ----------------------------------------------------------


@dataclass(frozen=True)
class Term:
    """Base class of symbolic Dolev-Yao messages."""


@dataclass(frozen=True)
class Atom(Term):
    """An atomic message: a name, a nonce or a symmetric key."""

    name: str

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class PublicKey(Term):
    """The public key :math:`pk(X)` of principal ``owner``."""

    owner: str

    def __str__(self) -> str:
        return f"pk({self.owner})"


@dataclass(frozen=True)
class PrivateKey(Term):
    """The private key :math:`sk(X)` of principal ``owner``."""

    owner: str

    def __str__(self) -> str:
        return f"sk({self.owner})"


@dataclass(frozen=True)
class Pair(Term):
    """The concatenation :math:`\\langle X, Y \\rangle`."""

    left: Term
    right: Term

    def __str__(self) -> str:
        return f"{self.left}, {self.right}"


@dataclass(frozen=True)
class Encrypted(Term):
    """The encryption :math:`\\{X\\}_K`; with a :class:`PrivateKey` it is a signature."""

    body: Term
    key: Term

    def __str__(self) -> str:
        return f"{{{self.body}}}{self.key}"


@dataclass(frozen=True)
class DolevYaoResult:
    """Whether a Dolev-Yao attacker can derive ``target`` from its knowledge.

    ``knowledge`` is the closure under analysis (projection and decryption
    with known keys); ``sizes`` is its size after each round of analysis.
    """

    target: Term
    derivable: bool
    knowledge: frozenset[Term]
    rounds: int
    sizes: tuple[int, ...]


@dataclass(frozen=True)
class LoweAttackResult:
    """Lowe's man-in-the-middle run on the Needham-Schroeder public-key protocol.

    ``bob_fooled`` means B finished believing it talked to A, although A
    only ever ran the protocol with the intruder I. ``rejected_at`` is the
    step at which an honest party refused a message, or ``None``.
    """

    fixed: bool
    bob_fooled: bool
    nonce_leaked: bool
    rejected_at: int | None
    transcript: tuple[ProtocolMessage, ...]


@dataclass(frozen=True)
class ModelCheckResult:
    """Outcome of a bounded breadth-first search for an authentication attack."""

    protocol: str
    attack_found: bool
    trace: tuple[ProtocolMessage, ...]
    states: int


# --- Kerberos -----------------------------------------------------------------


@dataclass(frozen=True)
class KerberosRealm:
    """A toy Kerberos realm: the KDC's keys and its clock policy.

    ``user_keys`` and ``service_keys`` are ``(name, key)`` pairs; times are
    integer seconds.
    """

    name: str
    tgs_key: bytes
    user_keys: tuple[tuple[str, bytes], ...]
    service_keys: tuple[tuple[str, bytes], ...]
    lifetime: int
    skew: int


@dataclass(frozen=True)
class KerberosTicket:
    """What a client holds after the AS and TGS exchanges.

    ``ticket`` is sealed under the service's key and opaque to the client.
    """

    client: str
    service: str
    session_key: bytes
    expires: int
    ticket: bytes


@dataclass(frozen=True)
class KerberosLogin:
    """Outcome of a login: the service ticket, if the password was right."""

    granted: bool
    ticket: KerberosTicket | None
    transcript: tuple[ProtocolMessage, ...]


@dataclass(frozen=True)
class APRequest:
    """A service request: the ticket and a fresh authenticator."""

    client: str
    service: str
    ticket: bytes
    authenticator: bytes


@dataclass(frozen=True)
class KerberosVerdict:
    """A service's decision on one request."""

    accepted: bool
    reason: str


# --- BAN logic ----------------------------------------------------------------


@dataclass(frozen=True)
class BANFormula:
    """A formula of the BAN logic of authentication.

    ``operator`` is one of ``believes``, ``sees``, ``said``, ``controls``,
    ``fresh``, ``key``, ``encrypted`` and ``and``; arguments are principal
    or message names, or nested formulas.
    """

    operator: str
    arguments: tuple[BANFormula | str, ...]

    def __str__(self) -> str:
        args = [str(a) for a in self.arguments]
        if self.operator in ("believes", "sees", "said", "controls"):
            symbol = {"believes": "|≡", "sees": "◁", "said": "|~", "controls": "⇒"}
            return f"{args[0]} {symbol[self.operator]} ({args[1]})"
        if self.operator == "key":
            return f"{args[0]} <-{args[2]}-> {args[1]}"
        if self.operator == "encrypted":
            return f"{{{args[0]}}}{args[1]}"
        if self.operator == "and":
            return ", ".join(args)
        return f"#({args[0]})"


@dataclass(frozen=True)
class BANResult:
    """The beliefs derived from a BAN idealization, and which goals hold."""

    derived: frozenset[BANFormula]
    goals: tuple[BANFormula, ...]
    achieved: tuple[bool, ...]
    rounds: int


# --- EKE and dictionary attacks -----------------------------------------------


@dataclass(frozen=True)
class EKEResult:
    """An encrypted key exchange: the keys both sides derived."""

    alice_key: int
    bob_key: int
    agreed: bool
    transcript: tuple[ProtocolMessage, ...]


@dataclass(frozen=True)
class DictionaryAttackResult:
    """An offline dictionary attack on one recorded login.

    ``candidates`` are the dictionary words consistent with the transcript;
    ``recovered`` is the password when exactly one candidate survives.
    """

    protocol: str
    candidates: tuple[str, ...]
    tested: int
    recovered: str | None


# --- entity authentication ----------------------------------------------------


@dataclass(frozen=True)
class ReflectionResult:
    """A reflection attack on a shared-key challenge-response protocol.

    ``accepted`` means A accepted the peer B; ``matching`` means some
    session of B has a matching conversation with A's (Bellare-Rogaway's
    definition of a secure run). An attack is ``accepted and not matching``.
    """

    accepted: bool
    matching: bool
    sessions: int
    transcript: tuple[ProtocolMessage, ...]


# --- negotiation and downgrades -----------------------------------------------


@dataclass(frozen=True)
class NegotiationResult:
    """A cipher-suite negotiation with an attacker rewriting the client's offer."""

    offered: tuple[str, ...]
    received: tuple[str, ...]
    chosen: str | None
    downgraded: bool
    detected: bool
    transcript: tuple[ProtocolMessage, ...]


@dataclass(frozen=True)
class LogjamResult:
    """A Logjam-style downgrade to export-grade Diffie-Hellman.

    ``success`` means the attacker solved the discrete logarithm within
    its budget, computed the session secret and forged both Finished
    messages, so neither side noticed.
    """

    group_bits: int
    success: bool
    aborted: bool
    dlog: DiscreteLogResult | None
    transcript: tuple[ProtocolMessage, ...]


@dataclass(frozen=True)
class SigmaResult:
    """A signed Diffie-Hellman run with an identity-misbinding attacker.

    ``misbinding`` means both parties accepted and share a key, but B
    believes its peer is the attacker while A believes it is B.
    """

    protocol: str
    alice_peer: str | None
    bob_peer: str | None
    keys_match: bool
    misbinding: bool
    transcript: tuple[ProtocolMessage, ...]


@dataclass(frozen=True)
class RenegotiationResult:
    """The plaintext stream the server attributes to the authenticated client."""

    server_stream: bytes
    injected: bool
    aborted: bool
    transcript: tuple[ProtocolMessage, ...]


# --- Signal -------------------------------------------------------------------


@dataclass(frozen=True)
class X3DHResult:
    """An X3DH key agreement: the secret each side derived."""

    alice_key: bytes
    bob_key: bytes
    signature_valid: bool
    one_time_prekey: bool
    transcript: tuple[ProtocolMessage, ...]

    @property
    def agreed(self) -> bool:
        """True when both sides derived the same non-empty secret."""
        return bool(self.alice_key) and self.alice_key == self.bob_key


@dataclass(frozen=True)
class RatchetMessage:
    """One double-ratchet message, with its header and plaintext."""

    index: int
    sender: str
    ratchet_public: int
    chain_index: int
    ciphertext: bytes
    plaintext: bytes


@dataclass(frozen=True)
class RatchetSession:
    """A double-ratchet conversation delivered in order."""

    messages: tuple[RatchetMessage, ...]
    decrypted: tuple[bool, ...]
    dh_steps: int


@dataclass(frozen=True)
class RatchetCompromise:
    """Which messages an attacker who stole Alice's state can read.

    The state is copied just before message ``compromised_at``.
    """

    compromised_at: int
    decryptable: tuple[bool, ...]
    senders: tuple[str, ...]


# --- KRACK --------------------------------------------------------------------


@dataclass(frozen=True)
class KRACKResult:
    """A key-reinstallation attack on a toy WPA2 four-way handshake.

    ``nonces`` is the packet number used for each data frame; ``reused``
    lists the frame pairs encrypted with the same keystream; ``recovered``
    is the plaintext the attacker read from the first such pair.
    """

    patched: bool
    nonces: tuple[int, ...]
    reused: tuple[tuple[int, int], ...]
    recovered: bytes | None
    transcript: tuple[ProtocolMessage, ...]


# --- TLS 1.3 ------------------------------------------------------------------


@dataclass(frozen=True)
class TLS13Result:
    """A TLS 1.3-shaped handshake and how it ended.

    ``detected`` names the check that caught an attack (``None`` when the
    handshake completed).
    """

    attack: str
    completed: bool
    version: str
    detected: str | None
    client_secret: bytes
    server_secret: bytes
    transcript: tuple[ProtocolMessage, ...]
