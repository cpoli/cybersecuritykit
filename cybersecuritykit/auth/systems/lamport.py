"""One-time passwords from a hash chain (Lamport, 1981).

L. Lamport, "Password authentication with insecure communication",
*Communications of the ACM* 24(11), 770-772 (1981). The user computes
:math:`x_i = H^i(s)` from a secret :math:`s`; the server stores only
:math:`x_n`. To log in the user sends :math:`x_{n-1}`, which the server
accepts if it hashes to the stored value, and then stores in its place. An
eavesdropper who sees :math:`x_{n-1}` would need a preimage to compute the
next password, and a stolen server file reveals nothing usable. S/KEY
(RFC 1760) and OTP (RFC 2289) deployed this. Lamport's one-time
*signatures*, a different construction from the same paper's era, are
taught in blockchainkit.
"""

import hashlib

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import LamportServer, LamportVerification

__all__ = ["lamport_chain", "lamport_server", "lamport_verify"]


def lamport_chain(secret: bytes, n: int) -> tuple[bytes, ...]:
    """The hash chain :math:`x_0 = s, x_{i+1} = H(x_i)` up to :math:`x_n`.

    Parameters
    ----------
    secret : bytes
        The user's non-empty secret :math:`s`.
    n : int
        Logins the chain supports, at least 1.

    Returns
    -------
    tuple of bytes
        :math:`(x_0, \\dots, x_n)`; logins use them from :math:`x_{n-1}` down to :math:`x_0`.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> len(auth.lamport_chain(b"secret", 3))
    4
    """
    _validation.byte_string(secret, "secret", allow_empty=False)
    _validation.integer(n, "n", minimum=1)
    chain = [secret]
    for _ in range(n):
        chain.append(hashlib.sha256(chain[-1]).digest())
    return tuple(chain)


def lamport_server(secret: bytes, n: int) -> LamportServer:
    """Set a server up with :math:`x_n`, the end of the user's chain.

    Parameters
    ----------
    secret : bytes
        The user's secret, used once at enrolment.
    n : int
        Logins allowed.

    Returns
    -------
    LamportServer
        The stored value and the logins left.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.lamport_server(b"secret", 3).remaining
    3
    """
    return LamportServer(lamport_chain(secret, n)[-1], n)


def lamport_verify(server: LamportServer, otp: bytes) -> LamportVerification:
    """Accept ``otp`` if it hashes to the stored value, and store it next.

    Parameters
    ----------
    server : LamportServer
        The server's state.
    otp : bytes
        The value the user sent.

    Returns
    -------
    LamportVerification
        Whether the login succeeded, and the server's new state (unchanged on failure).

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> chain = auth.lamport_chain(b"secret", 3)
    >>> server = auth.lamport_server(b"secret", 3)
    >>> auth.lamport_verify(server, chain[2]).accepted
    True
    >>> auth.lamport_verify(server, chain[1]).accepted
    False
    """
    _validation.byte_string(otp, "otp")
    if server.remaining == 0 or hashlib.sha256(otp).digest() != server.last:
        return LamportVerification(False, server)
    return LamportVerification(True, LamportServer(otp, server.remaining - 1))
