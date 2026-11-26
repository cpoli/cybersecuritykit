"""Rainbow tables: a time-memory trade-off for inverting unsalted hashes (Oechslin, 2003).

P. Oechslin, "Making a faster cryptanalytic time-memory trade-off",
*CRYPTO 2003*, LNCS 2729, pp. 617-630. Hellman's 1980 trade-off stores only
the start and end of long chains that alternate hashing with a reduction
function back into the password space. Oechslin used a different reduction
function in every column, so two chains that collide merge only if they
collide in the same column, and a lookup needs one table instead of many.
The toy hashes with SHA-256 over a tiny password space, so coverage can be
checked exhaustively; salts defeat it, as they do the real thing.
"""

import hashlib
import random
from string import ascii_lowercase

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import RainbowLookup, RainbowTable
from cybersecuritykit.constants import DEFAULT_SEED

__all__ = ["rainbow_coverage", "rainbow_lookup", "rainbow_table"]


def _hash(password: str) -> bytes:
    return hashlib.sha256(password.encode()).digest()


def _reduce(digest: bytes, column: int, length: int, alphabet: str) -> str:
    index = (int.from_bytes(digest[:8], "big") + column) % len(alphabet) ** length
    chars = []
    for _ in range(length):
        index, r = divmod(index, len(alphabet))
        chars.append(alphabet[r])
    return "".join(chars)


def _chain(table: RainbowTable, start: str) -> list[str]:
    chain = [start]
    for column in range(table.chain_length):
        chain.append(_reduce(_hash(chain[-1]), column, table.length, table.alphabet))
    return chain


def rainbow_table(
    length: int,
    *,
    chains: int,
    chain_length: int,
    alphabet: str = ascii_lowercase,
    seed: int = DEFAULT_SEED,
) -> RainbowTable:
    """Build a rainbow table over passwords of ``length`` characters.

    Each chain runs :math:`p_{i+1} = R_i(H(p_i))` for :math:`i = 0, \\dots,
    t-1` from a random start; only the endpoint :math:`p_t` and the start are
    kept. Chains that reach an endpoint already stored are dropped as merges.

    Parameters
    ----------
    length : int
        Password length, at least 1.
    chains : int
        Chains to compute, at least 1.
    chain_length : int
        Passwords per chain, :math:`t`, at least 1.
    alphabet : str, optional
        Distinct characters, at least two.
    seed : int, optional
        Seed of the chain starts.

    Returns
    -------
    RainbowTable
        Endpoint-to-start pairs and the parameters needed to regenerate chains.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> table = auth.rainbow_table(3, chains=20, chain_length=10, alphabet="abcd", seed=1)
    >>> table.space, len(table.endpoints) <= 20
    (64, True)
    """
    _validation.integer(length, "length", minimum=1)
    _validation.integer(chains, "chains", minimum=1)
    _validation.integer(chain_length, "chain_length", minimum=1)
    if len(alphabet) < 2 or len(set(alphabet)) != len(alphabet):
        raise ValueError("alphabet must have at least two distinct characters")
    _validation.seed(seed)
    rng = random.Random(seed)
    table = RainbowTable({}, length, alphabet, chain_length, chains)
    endpoints: dict[str, str] = {}
    for _ in range(chains):
        start = "".join(rng.choice(alphabet) for _ in range(length))
        endpoints.setdefault(_chain(table, start)[-1], start)
    return RainbowTable(endpoints, length, alphabet, chain_length, chains)


def rainbow_lookup(table: RainbowTable, digest: bytes) -> RainbowLookup:
    """Search a rainbow table for a password hashing to ``digest``.

    For each column :math:`i` from the last down to the first, assume the
    password sits there, finish the chain from :math:`R_i(h)` to its end, and
    regenerate the stored chain on an endpoint match. A match whose chain does
    not contain the password is a false alarm.

    Parameters
    ----------
    table : RainbowTable
        The precomputed table.
    digest : bytes
        A 32-byte unsalted SHA-256 digest.

    Returns
    -------
    RainbowLookup
        The password if found, with the hashes spent and false alarms met.

    Examples
    --------
    >>> import hashlib
    >>> from cybersecuritykit import auth
    >>> table = auth.rainbow_table(2, chains=30, chain_length=8, alphabet="abc", seed=1)
    >>> auth.rainbow_lookup(table, hashlib.sha256(b"ca").digest()).password
    'ca'
    """
    _validation.byte_string(digest, "digest")
    if len(digest) != 32:
        raise ValueError("digest must be a 32-byte SHA-256 digest")
    hashes = false_alarms = 0
    t = table.chain_length
    for column in range(t - 1, -1, -1):
        candidate = _reduce(digest, column, table.length, table.alphabet)
        for later in range(column + 1, t):
            candidate = _reduce(_hash(candidate), later, table.length, table.alphabet)
            hashes += 1
        if candidate not in table.endpoints:
            continue
        password = table.endpoints[candidate]
        for later in range(t):
            hashes += 1
            h = _hash(password)
            if h == digest:
                return RainbowLookup(password, hashes, false_alarms)
            password = _reduce(h, later, table.length, table.alphabet)
        false_alarms += 1
    return RainbowLookup(None, hashes, false_alarms)


def rainbow_coverage(table: RainbowTable) -> float:
    """Fraction of the password space lying on the table's stored chains.

    Parameters
    ----------
    table : RainbowTable
        The precomputed table.

    Returns
    -------
    float
        Distinct passwords in columns :math:`0` to :math:`t-1`, over
        :attr:`~cybersecuritykit.auth.core.base.RainbowTable.space`.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> table = auth.rainbow_table(2, chains=30, chain_length=8, alphabet="abc", seed=1)
    >>> round(auth.rainbow_coverage(table), 3)
    0.889
    """
    covered: set[str] = set()
    for start in table.endpoints.values():
        covered.update(_chain(table, start)[:-1])
    return len(covered) / table.space
