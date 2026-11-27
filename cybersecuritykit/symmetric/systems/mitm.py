"""Meet-in-the-middle on double encryption (1981).

R. C. Merkle and M. E. Hellman, "On the security of multiple encryption",
*Communications of the ACM* 24(7), 465-467 (1981),
https://doi.org/10.1145/358699.358718. Encrypting twice under independent
:math:`k`-bit keys does not give a :math:`2k`-bit key. From one known pair,

.. math::

    E_{K_1}(P) = D_{K_2}(C),

so tabulate the left side for every :math:`K_1`, compute the right side for
every :math:`K_2`, and match: :math:`2 \\cdot 2^k` operations and
:math:`2^k` memory instead of :math:`2^{2k}`. About
:math:`2^{2k - n}` wrong pairs survive one :math:`n`-bit block, so a few
more pairs pin the key down. This is why Triple DES, not double DES,
replaced DES.

Here the cipher is the 4-round Heys SPN under
:func:`~cybersecuritykit.symmetric.systems.spn.spn_key_schedule`, with both keys
restricted to :math:`k \\le 16` bits.
"""

from collections import defaultdict
from collections.abc import Sequence

from cybersecuritykit.symmetric.core.base import MeetInTheMiddleResult
from cybersecuritykit.symmetric.systems.hellman import _check_key_bits
from cybersecuritykit.symmetric.systems.spn import spn_decrypt, spn_encrypt, spn_key_schedule
from cybersecuritykit.symmetric.utils.words import check_word

__all__ = ["double_encrypt", "meet_in_the_middle"]


def double_encrypt(block: int, key1: int, key2: int) -> int:
    """Encrypt a 16-bit block with the SPN under ``key1``, then under ``key2``.

    Parameters
    ----------
    block : int
        16-bit plaintext.
    key1, key2 : int
        16-bit master keys.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> inner = symmetric.spn_cipher(0x0001)
    >>> outer = symmetric.spn_cipher(0x0002)
    >>> c = symmetric.double_encrypt(0x1234, 0x0001, 0x0002)
    >>> c.to_bytes(2, "big") == outer.encrypt(inner.encrypt(b"\\x12\\x34"))
    True
    """
    check_word(block, 16, "block")
    return spn_encrypt(spn_encrypt(block, spn_key_schedule(key1)), spn_key_schedule(key2))


def meet_in_the_middle(
    pairs: Sequence[tuple[int, int]], key_bits: int = 16
) -> MeetInTheMiddleResult:
    """Find every key pair consistent with known plaintext-ciphertext pairs.

    Parameters
    ----------
    pairs : sequence of tuple of int
        Known ``(plaintext, ciphertext)`` pairs of :func:`double_encrypt`.
    key_bits : int, optional
        Both keys are below :math:`2^k`, 1 to 16.

    Returns
    -------
    MeetInTheMiddleResult

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> pairs = [(p, symmetric.double_encrypt(p, 0x9, 0x5)) for p in (0, 1, 2)]
    >>> (0x9, 0x5) in symmetric.meet_in_the_middle(pairs, key_bits=4).keys
    True
    """
    known = tuple(pairs)
    if not known:
        raise ValueError("need at least one pair")
    for p, c in known:
        check_word(p, 16, "plaintext")
        check_word(c, 16, "ciphertext")
    size = _check_key_bits(key_bits) + 1
    (p0, c0), rest = known[0], known[1:]
    middle: defaultdict[int, list[int]] = defaultdict(list)
    for k1 in range(size):
        middle[spn_encrypt(p0, spn_key_schedule(k1))].append(k1)
    candidates = 0
    keys = []
    for k2 in range(size):
        for k1 in middle.get(spn_decrypt(c0, spn_key_schedule(k2)), ()):
            candidates += 1
            if all(double_encrypt(p, k1, k2) == c for p, c in rest):
                keys.append((k1, k2))
    return MeetInTheMiddleResult(tuple(sorted(keys)), candidates, 2 * size)
