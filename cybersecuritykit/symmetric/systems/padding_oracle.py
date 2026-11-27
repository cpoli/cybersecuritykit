"""Vaudenay's CBC padding-oracle attack (2002).

S. Vaudenay, "Security flaws induced by CBC padding - applications to
SSL, IPSEC, WTLS...", *EUROCRYPT 2002*, LNCS 2332, 534-545,
https://doi.org/10.1007/3-540-46035-7_35. CBC decryption gives
:math:`P_i = D_K(C_i) \\oplus C_{i-1}`, and a receiver that reveals whether
the PKCS#7 padding of the result is valid answers one bit about
:math:`P_i`. Send :math:`(C', C_i)` with a forged previous block: when the
last byte decrypts to ``0x01``,

.. math::

    D_K(C_i)_{n} = C'_{n} \\oplus \\texttt{01}, \\qquad
    P_{i,n} = D_K(C_i)_{n} \\oplus C_{i-1,n},

and fixing the recovered bytes to ``02 02``, ``03 03 03`` and so on walks
left through the block: at most :math:`256` queries per byte, no key. A
guess that makes the last byte ``02`` can also pass when the next byte
happens to be ``02``, so the first byte is confirmed by changing its
neighbour. The cure is to authenticate the ciphertext before decrypting
it (encrypt-then-MAC), or to use an AEAD mode such as GCM.
"""

from collections.abc import Callable

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import BlockCipher, PaddingOracleResult
from cybersecuritykit.symmetric.systems.modes import cbc_decrypt, pkcs7_unpad

__all__ = ["make_padding_oracle", "padding_oracle_attack"]


def make_padding_oracle(cipher: BlockCipher) -> Callable[[bytes, bytes], bool]:
    """A simulated receiver that leaks only whether CBC padding is valid.

    Parameters
    ----------
    cipher : BlockCipher
        The receiver's keyed cipher, hidden inside the returned closure.

    Returns
    -------
    callable
        ``oracle(iv, ciphertext) -> bool``; malformed input is ``False``.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = symmetric.spn_cipher(0x3A94)
    >>> oracle = symmetric.make_padding_oracle(cipher)
    >>> oracle(b"iv", symmetric.cbc_encrypt(cipher, b"iv", b"hi\\x02\\x02"))
    True
    """

    def oracle(iv: bytes, ciphertext: bytes) -> bool:
        try:
            pkcs7_unpad(cbc_decrypt(cipher, iv, ciphertext), cipher.block_size)
        except ValueError:
            return False
        return True

    return oracle


def padding_oracle_attack(
    oracle: Callable[[bytes, bytes], bool], iv: bytes, ciphertext: bytes, block_size: int
) -> PaddingOracleResult:
    """Decrypt CBC ciphertext with nothing but a padding oracle.

    Parameters
    ----------
    oracle : callable
        ``oracle(iv, ciphertext) -> bool``, e.g. from :func:`make_padding_oracle`.
    iv : bytes
        The IV sent with the ciphertext.
    ciphertext : bytes
        Whole blocks.
    block_size : int
        Block size in bytes, 2 to 255.

    Returns
    -------
    PaddingOracleResult
        The unpadded plaintext and the number of oracle queries.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = symmetric.spn_cipher(0x3A94)
    >>> c = symmetric.cbc_encrypt(cipher, b"iv", symmetric.pkcs7_pad(b"toy", 2))
    >>> oracle = symmetric.make_padding_oracle(cipher)
    >>> symmetric.padding_oracle_attack(oracle, b"iv", c, 2).plaintext
    b'toy'
    """
    _validation.integer(block_size, "block_size", minimum=2)
    if block_size > 255:
        raise ValueError("block_size must be between 2 and 255")
    _validation.byte_string(iv, "iv")
    _validation.byte_string(ciphertext, "ciphertext", allow_empty=False)
    n = block_size
    if len(iv) != n:
        raise ValueError(f"iv must be {n} bytes")
    if len(ciphertext) % n:
        raise ValueError(f"ciphertext length must be a multiple of {n} bytes")
    queries = 0

    def ask(previous: bytearray, block: bytes) -> bool:
        nonlocal queries
        queries += 1
        return oracle(bytes(previous), block)

    blocks = [iv] + [ciphertext[i : i + n] for i in range(0, len(ciphertext), n)]
    plaintext = bytearray()
    for previous, block in zip(blocks, blocks[1:], strict=False):
        intermediate = bytearray(n)
        for pos in range(n - 1, -1, -1):
            pad = n - pos
            forged = bytearray(previous)
            for k in range(pos + 1, n):
                forged[k] = intermediate[k] ^ pad
            for guess in range(256):
                forged[pos] = guess
                if not ask(forged, block):
                    continue
                if pos == n - 1:
                    forged[pos - 1] ^= 0xFF
                    confirmed = ask(forged, block)
                    forged[pos - 1] ^= 0xFF
                    if not confirmed:
                        continue
                break
            else:
                raise ValueError("the oracle accepted no guess; is it a padding oracle?")
            intermediate[pos] = forged[pos] ^ pad
        plaintext += bytes(a ^ b for a, b in zip(intermediate, previous, strict=True))
    return PaddingOracleResult(pkcs7_unpad(bytes(plaintext), n), queries)
