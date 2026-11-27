"""Fixed-width words and the adapter from integer block functions to block ciphers.

The adapter returns a :class:`~cybersecuritykit.symmetric.core.base.BlockCipher`.

The toy ciphers work on Python ``int`` blocks, most significant bit first,
because that is how the papers draw them. The modes of operation work on
``bytes``. :func:`block_cipher` joins the two.
"""

from collections.abc import Callable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import BlockCipher

__all__ = ["block_cipher", "check_word", "check_words", "rotate_left"]


def check_word(value: int, bits: int, name: str) -> int:
    """Return ``value`` after checking it is an ``int`` in :math:`[0, 2^{bits})`."""
    _validation.integer(value, name)
    if value >> bits:
        raise ValueError(f"{name} must fit in {bits} bits")
    return value


def check_words(values: Sequence[int], bits: int, name: str, minimum: int) -> tuple[int, ...]:
    """Return ``values`` as a tuple of at least ``minimum`` checked words."""
    words = tuple(values)
    if len(words) < minimum:
        raise ValueError(f"need at least {_COUNT.get(minimum, str(minimum))} {name}s")
    for word in words:
        check_word(word, bits, name)
    return words


_COUNT = {1: "one", 2: "two"}


def rotate_left(value: int, shift: int, bits: int) -> int:
    """Rotate a ``bits``-bit word left by ``shift`` places."""
    shift %= bits
    mask = (1 << bits) - 1
    return ((value << shift) | (value >> (bits - shift))) & mask


def block_cipher(
    name: str,
    block_size: int,
    encrypt: Callable[[int], int],
    decrypt: Callable[[int], int],
) -> BlockCipher:
    """Wrap integer block functions as a block cipher on ``block_size`` bytes.

    The result is a :class:`~cybersecuritykit.symmetric.core.base.BlockCipher`.
    """

    def wrap(function: Callable[[int], int]) -> Callable[[bytes], bytes]:
        def apply(block: bytes) -> bytes:
            _validation.byte_string(block, "block")
            if len(block) != block_size:
                raise ValueError(f"block must be {block_size} bytes")
            return function(int.from_bytes(block, "big")).to_bytes(block_size, "big")

        return apply

    return BlockCipher(name, block_size, wrap(encrypt), wrap(decrypt))
