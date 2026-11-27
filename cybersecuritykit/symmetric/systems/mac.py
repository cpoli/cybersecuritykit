"""CBC-MAC and its splicing forgery (1994).

M. Bellare, J. Kilian and P. Rogaway, "The security of the cipher block
chaining message authentication code", *CRYPTO '94*; journal version in
*Journal of Computer and System Sciences* 61(3), 362-399 (2000),
https://doi.org/10.1006/jcss.1999.1694. CBC-MAC runs CBC with a zero IV and
keeps the last block,

.. math::

    T_0 = 0, \\qquad T_i = E_K(T_{i-1} \\oplus M_i), \\qquad
    \\mathrm{MAC}(M) = T_\\ell,

and is a secure PRF for messages of one fixed length. With variable
lengths it fails: from :math:`(M, T)` and :math:`(M', T')`, the message
:math:`M \\,\\|\\, (M'_1 \\oplus T) \\,\\|\\, M'_2 \\dots M'_{\\ell'}` has tag
:math:`T'`, with no key. Prepending the block count (or CMAC, or
encrypting the last block under a second key) closes the gap.
"""

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import BlockCipher, CBCMACForgery
from cybersecuritykit.symmetric.systems.modes import cbc_encrypt

__all__ = ["cbc_mac", "cbc_mac_forge"]


def _check_blocks(message: bytes, name: str, block_size: int) -> bytes:
    _validation.byte_string(message, name, allow_empty=False)
    if len(message) % block_size:
        raise ValueError(f"{name} length must be a multiple of {block_size} bytes")
    return message


def cbc_mac(cipher: BlockCipher, message: bytes, length_prefix: bool = False) -> bytes:
    """Raw CBC-MAC of a whole number of blocks.

    Parameters
    ----------
    cipher : BlockCipher
        The keyed block cipher.
    message : bytes
        Non-empty, a multiple of the block size (no padding is applied).
    length_prefix : bool, optional
        Prepend a block holding the number of message blocks, which makes
        the MAC secure for variable-length messages.

    Returns
    -------
    bytes
        One block.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = symmetric.spn_cipher(0x3A94)
    >>> len(symmetric.cbc_mac(cipher, b"four"))
    2
    """
    n = cipher.block_size
    _check_blocks(message, "message", n)
    if length_prefix:
        message = (len(message) // n).to_bytes(n, "big") + message
    return cbc_encrypt(cipher, bytes(n), message)[-n:]


def cbc_mac_forge(message1: bytes, tag1: bytes, message2: bytes, tag2: bytes) -> CBCMACForgery:
    """Splice two tagged messages into a third that verifies under raw CBC-MAC.

    Parameters
    ----------
    message1, message2 : bytes
        Messages whose tags are known; whole blocks of the tag's size.
    tag1, tag2 : bytes
        Their CBC-MAC tags.

    Returns
    -------
    CBCMACForgery
        A new message whose tag is ``tag2``.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = symmetric.spn_cipher(0x3A94)
    >>> m1, m2 = b"ab", b"cdef"
    >>> f = symmetric.cbc_mac_forge(m1, symmetric.cbc_mac(cipher, m1),
    ...                             m2, symmetric.cbc_mac(cipher, m2))
    >>> symmetric.cbc_mac(cipher, f.message) == f.tag
    True
    """
    _validation.byte_string(tag1, "tag1", allow_empty=False)
    _validation.byte_string(tag2, "tag2", allow_empty=False)
    n = len(tag1)
    if len(tag2) != n:
        raise ValueError("tag1 and tag2 must have the same length")
    _check_blocks(message1, "message1", n)
    _check_blocks(message2, "message2", n)
    first = bytes(a ^ b for a, b in zip(message2[:n], tag1, strict=True))
    return CBCMACForgery(message1 + first + message2[n:], tag2)
