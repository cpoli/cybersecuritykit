"""Password files, salts and offline guessing (Morris and Thompson, 1979).

R. Morris and K. Thompson, "Password security: a case history",
*Communications of the ACM* 22(11), 594-597 (1979). Unix stored each
password encrypted, so a stolen file did not reveal it directly. Two changes
made offline guessing expensive: the encryption was slowed down (DES applied
25 times), and "the 12-bit random quantity (called the salt)" was stored with
each entry, so that one guess must be hashed separately for every salt and a
table computed once no longer matches every user. The toy hashes with SHA-256
iterated ``rounds`` times in place of modified DES.
"""

import hashlib
import random
from collections.abc import Iterable, Mapping

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import CrackResult, PasswordFile, PasswordRecord
from cybersecuritykit.constants import DEFAULT_SEED

__all__ = [
    "guessing_attack",
    "hash_password",
    "password_file",
    "precomputed_attack",
    "verify_password",
]


def hash_password(password: str, salt: bytes = b"", rounds: int = 1) -> bytes:
    """Hash a password: SHA-256 of ``salt + password``, applied ``rounds`` times.

    Parameters
    ----------
    password : str
        The password, encoded as UTF-8.
    salt : bytes, optional
        The salt; empty for an unsalted file.
    rounds : int, optional
        Iterations, at least 1.

    Returns
    -------
    bytes
        The 32-byte digest.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.hash_password("kabo").hex()[:16]
    '14132cbab5be02d3'
    """
    if type(password) is not str:
        raise TypeError("password must be a string")
    _validation.byte_string(salt, "salt")
    _validation.integer(rounds, "rounds", minimum=1)
    digest = hashlib.sha256(salt + password.encode()).digest()
    for _ in range(rounds - 1):
        digest = hashlib.sha256(digest).digest()
    return digest


def password_file(
    passwords: Mapping[str, str],
    *,
    salt_bits: int = 0,
    rounds: int = 1,
    seed: int = DEFAULT_SEED,
) -> PasswordFile:
    """Build a password file from users' passwords.

    Each record stores :math:`(u, s, H^{r}(s \\| p))` with a fresh random salt
    :math:`s` of ``salt_bits`` bits, so two users with the same password get
    different records unless their salts collide.

    Parameters
    ----------
    passwords : mapping of str to str
        Each user's password.
    salt_bits : int, optional
        Salt length in bits, 0 to 128; Morris and Thompson used 12.
    rounds : int, optional
        Hash iterations; Morris and Thompson ran DES 25 times.
    seed : int, optional
        Seed of the salts.

    Returns
    -------
    PasswordFile
        One record per user.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> file = auth.password_file({"alice": "kabo", "bob": "kabo"}, salt_bits=12, seed=1)
    >>> file.records[0].digest == file.records[1].digest
    False
    """
    _validation.integer(salt_bits, "salt_bits")
    if salt_bits > 128:
        raise ValueError("salt_bits must be at most 128")
    _validation.integer(rounds, "rounds", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    size = (salt_bits + 7) // 8
    records = []
    for user, password in passwords.items():
        if type(user) is not str:
            raise TypeError("user names must be strings")
        salt = rng.getrandbits(salt_bits).to_bytes(size, "big") if salt_bits else b""
        records.append(PasswordRecord(user, salt, hash_password(password, salt, rounds)))
    return PasswordFile(tuple(records), salt_bits, rounds)


def verify_password(file: PasswordFile, user: str, password: str) -> bool:
    """Check a login against the password file.

    Parameters
    ----------
    file : PasswordFile
        The stored records.
    user : str
        The account name.
    password : str
        The password typed.

    Returns
    -------
    bool
        Whether ``user`` exists and the password hashes to the stored digest.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> file = auth.password_file({"alice": "kabo"}, salt_bits=12)
    >>> auth.verify_password(file, "alice", "kabo"), auth.verify_password(file, "alice", "x")
    (True, False)
    """
    for record in file.records:
        if record.user == user:
            return hash_password(password, record.salt, file.rounds) == record.digest
    return False


def precomputed_attack(file: PasswordFile, words: Iterable[str]) -> CrackResult:
    """Hash a word list once and look every record up in the resulting table.

    Without salt one table serves every user, and every file, hashed the same
    way. A salted record is not in the table, because its digest depends on a
    salt the table was not computed with.

    Parameters
    ----------
    file : PasswordFile
        The stolen records.
    words : iterable of str
        Candidate passwords, hashed without salt.

    Returns
    -------
    CrackResult
        Users whose digest appeared in the table; ``hashes`` counts the table.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> file = auth.password_file({"alice": "kabo", "bob": "kabo"})
    >>> sorted(auth.precomputed_attack(file, ["tusemi", "kabo"]).cracked)
    ['alice', 'bob']
    """
    table: dict[bytes, tuple[int, str]] = {}
    count = 0
    for count, word in enumerate(words, start=1):
        table.setdefault(hash_password(word, rounds=file.rounds), (count, word))
    cracked, numbers = {}, {}
    for record in file.records:
        if record.digest in table:
            numbers[record.user], cracked[record.user] = table[record.digest]
    return CrackResult(cracked, numbers, count, count * file.rounds, len(file.records))


def guessing_attack(
    file: PasswordFile, guesses: Iterable[str], *, max_guesses: int | None = None
) -> CrackResult:
    """Try guesses in order against every uncracked record.

    Each guess is hashed once per distinct salt among the records not yet
    cracked, so :math:`n` users with distinct salts multiply the cost of a
    guess by :math:`n`.

    Parameters
    ----------
    file : PasswordFile
        The stolen records.
    guesses : iterable of str
        Candidate passwords, most likely first.
    max_guesses : int or None, optional
        Stop after this many guesses.

    Returns
    -------
    CrackResult
        What was cracked, by which guess, at what cost.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> file = auth.password_file({"alice": "kabo", "bob": "tusemi"}, salt_bits=12, seed=1)
    >>> result = auth.guessing_attack(file, ["kabo", "tusemi"])
    >>> result.fraction, result.hashes
    (1.0, 3)
    """
    if max_guesses is not None:
        _validation.integer(max_guesses, "max_guesses", minimum=1)
    remaining = list(file.records)
    cracked: dict[str, str] = {}
    numbers: dict[str, int] = {}
    tried = hashes = 0
    for guess in guesses:
        if not remaining or (max_guesses is not None and tried >= max_guesses):
            break
        tried += 1
        digests = {}
        for salt in dict.fromkeys(record.salt for record in remaining):
            digests[salt] = hash_password(guess, salt, file.rounds)
            hashes += file.rounds
        for record in [r for r in remaining if digests[r.salt] == r.digest]:
            cracked[record.user], numbers[record.user] = guess, tried
            remaining.remove(record)
    return CrackResult(cracked, numbers, tried, hashes, len(file.records))
