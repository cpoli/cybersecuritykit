"""Challenge-response authentication: CHAP (RFC 1994, 1996).

W. Simpson, "PPP Challenge Handshake Authentication Protocol (CHAP)",
RFC 1994 (1996). The server sends an identifier and a fresh random
challenge; the client answers with :math:`\\mathrm{MD5}(\\text{id} \\|
\\text{secret} \\| \\text{challenge})`. The secret never crosses the link and
a recorded response does not replay against a new challenge, but anyone who
captures one exchange can test password guesses offline, each challenge
acting like a salt. The toy draws challenges from a seeded generator.
"""

import hashlib
import hmac
import random
from collections.abc import Iterable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import CHAPExchange, CrackResult
from cybersecuritykit.constants import DEFAULT_SEED

__all__ = [
    "chap_challenge",
    "chap_dictionary_attack",
    "chap_exchange",
    "chap_response",
    "chap_verify",
]


def chap_challenge(seed: int = DEFAULT_SEED, size: int = 16) -> bytes:
    """Draw a challenge from a seeded generator.

    Parameters
    ----------
    seed : int, optional
        Seed of the server's generator.
    size : int, optional
        Challenge length in bytes, at least 1.

    Returns
    -------
    bytes
        The challenge.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> len(auth.chap_challenge(seed=1))
    16
    """
    _validation.seed(seed)
    _validation.integer(size, "size", minimum=1)
    return random.Random(seed).randbytes(size)


def chap_response(identifier: int, secret: str, challenge: bytes) -> bytes:
    """The CHAP response :math:`\\mathrm{MD5}(\\text{id} \\| \\text{secret} \\| \\text{challenge})`.

    Parameters
    ----------
    identifier : int
        The one-octet identifier, 0 to 255.
    secret : str
        The shared secret, encoded as UTF-8.
    challenge : bytes
        The server's challenge.

    Returns
    -------
    bytes
        The 16-byte response.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> len(auth.chap_response(1, "kabo", b"challenge"))
    16
    """
    _validation.integer(identifier, "identifier")
    if identifier > 255:
        raise ValueError("identifier must be at most 255")
    if type(secret) is not str:
        raise TypeError("secret must be a string")
    _validation.byte_string(challenge, "challenge")
    return hashlib.md5(bytes([identifier]) + secret.encode() + challenge).digest()


def chap_verify(identifier: int, secret: str, challenge: bytes, response: bytes) -> bool:
    """Check a response against the expected one in constant time.

    Parameters
    ----------
    identifier : int
        The identifier the server sent.
    secret : str
        The shared secret the server holds.
    challenge : bytes
        The challenge the server sent.
    response : bytes
        The client's answer.

    Returns
    -------
    bool
        Whether the response is correct.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> c = auth.chap_challenge(seed=1)
    >>> auth.chap_verify(1, "kabo", c, auth.chap_response(1, "kabo", c))
    True
    """
    return hmac.compare_digest(chap_response(identifier, secret, challenge), response)


def chap_exchange(
    user: str, secret: str, *, identifier: int = 1, seed: int = DEFAULT_SEED
) -> CHAPExchange:
    """Simulate one CHAP exchange as an eavesdropper records it.

    Parameters
    ----------
    user : str
        The client's name, sent in the clear.
    secret : str
        The client's password.
    identifier : int, optional
        The identifier.
    seed : int, optional
        Seed of the challenge.

    Returns
    -------
    CHAPExchange
        Name, identifier, challenge and response: everything on the wire.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.chap_exchange("alice", "kabo").user
    'alice'
    """
    challenge = chap_challenge(seed)
    return CHAPExchange(user, identifier, challenge, chap_response(identifier, secret, challenge))


def chap_dictionary_attack(exchanges: Sequence[CHAPExchange], words: Iterable[str]) -> CrackResult:
    """Test candidate secrets offline against recorded exchanges.

    Every exchange has its own challenge, so each guess costs one hash per
    exchange not yet cracked.

    Parameters
    ----------
    exchanges : sequence of CHAPExchange
        Recorded exchanges.
    words : iterable of str
        Candidate secrets, most likely first.

    Returns
    -------
    CrackResult
        The secrets recovered.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> exchange = auth.chap_exchange("alice", "kabo")
    >>> dict(auth.chap_dictionary_attack([exchange], ["tusi", "kabo"]).cracked)
    {'alice': 'kabo'}
    """
    remaining = list(exchanges)
    cracked: dict[str, str] = {}
    numbers: dict[str, int] = {}
    tried = hashes = 0
    for word in words:
        if not remaining:
            break
        tried += 1
        for x in list(remaining):
            hashes += 1
            if chap_response(x.identifier, word, x.challenge) == x.response:
                cracked[x.user], numbers[x.user] = word, tried
                remaining.remove(x)
    return CrackResult(cracked, numbers, tried, hashes, len(exchanges))
