"""Adaptive password hashing with a tunable cost (Provos and Mazieres, 1999).

N. Provos and D. Mazieres, "A future-adaptable password scheme",
*Proceedings of the 1999 USENIX Annual Technical Conference, FREENIX
Track*, pp. 81-91. bcrypt's "expensive key schedule" (EksBlowfish) runs
:math:`2^{\\text{cost}}` rounds that alternately mix the password and the
salt into the cipher state, then encrypts ``"OrpheanBeholderScryDoubt"``.
The cost is stored with the hash, so it can rise as hardware gets faster
without changing the scheme. The toy keeps that schedule but replaces
Blowfish's key setup with SHA-256 over the running state. PBKDF2, a fixed
iteration count rather than an adaptive one, is taught in blockchainkit.
"""

import hashlib

from cybersecuritykit import _validation
from cybersecuritykit.auth.core.base import SlowHash

__all__ = ["adaptive_cost", "eks_hash"]

_MAGIC = b"OrpheanBeholderScryDoubt"


def eks_hash(password: str, salt: bytes, cost: int) -> SlowHash:
    """Hash a password with bcrypt's expensive key schedule, on SHA-256.

    .. math::

       s_0 = H(\\text{salt} \\| k), \\quad
       s_{i+1} = H(H(s_i \\| k) \\| \\text{salt}) \\ (i < 2^{c}), \\quad
       h = H(s_{2^c} \\| \\texttt{OrpheanBeholderScryDoubt})

    Parameters
    ----------
    password : str
        The password :math:`k`, encoded as UTF-8.
    salt : bytes
        A non-empty salt.
    cost : int
        The cost :math:`c`, 0 to 24; each step doubles the work.

    Returns
    -------
    SlowHash
        The digest, the cost and the :math:`2^{c+1} + 2` hashes it took.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.eks_hash("kabo", b"salt", 4).work
    34
    """
    if type(password) is not str:
        raise TypeError("password must be a string")
    _validation.byte_string(salt, "salt", allow_empty=False)
    _validation.integer(cost, "cost")
    if cost > 24:
        raise ValueError("cost must be at most 24")
    key = password.encode()
    state = hashlib.sha256(salt + key).digest()
    for _ in range(2**cost):
        state = hashlib.sha256(state + key).digest()
        state = hashlib.sha256(state + salt).digest()
    digest = hashlib.sha256(state + _MAGIC).digest()
    return SlowHash(digest, cost, 2 ** (cost + 1) + 2)


def adaptive_cost(
    year: int, *, base_year: int = 1999, base_cost: int = 6, doubling_years: float = 2.0
) -> int:
    """The cost that keeps hashing time constant as hardware speeds up.

    If computing speed doubles every :math:`d` years, the cost must rise by
    one every :math:`d` years:
    :math:`c(y) = c_0 + \\lfloor (y - y_0) / d \\rfloor`.

    Parameters
    ----------
    year : int
        The year to choose a cost for, not before ``base_year``.
    base_year : int, optional
        The year ``base_cost`` was chosen.
    base_cost : int, optional
        OpenBSD's 1999 default for ordinary users was 6.
    doubling_years : float, optional
        Years per doubling of attacker speed; positive.

    Returns
    -------
    int
        The cost for ``year``.

    Examples
    --------
    >>> from cybersecuritykit import auth
    >>> auth.adaptive_cost(2025)
    19
    """
    _validation.integer(year, "year")
    _validation.integer(base_year, "base_year")
    _validation.integer(base_cost, "base_cost")
    _validation.positive(doubling_years, "doubling_years")
    if year < base_year:
        raise ValueError("year must not be before base_year")
    return base_cost + int((year - base_year) // doubling_years)
