"""Block cipher modes of operation (1980).

National Bureau of Standards, *DES Modes of Operation*, FIPS PUB 81
(December 2, 1980), extended by M. Dworkin, *Recommendation for Block Cipher
Modes of Operation*, NIST SP 800-38A (2001), https://doi.org/10.6028/NIST.SP.800-38A.
A block cipher only maps one block; a mode turns it into a cipher for
messages. ECB encrypts every block alone, so equal plaintext blocks give
equal ciphertext blocks. CBC chains each block into the next,

.. math::

    C_i = E_K(P_i \\oplus C_{i-1}), \\qquad C_0 = \\mathrm{IV},

and CFB, OFB and CTR turn the block cipher into a keystream generator, so
they need no padding. None of these modes authenticates anything: see
:func:`~cybersecuritykit.symmetric.systems.mac.cbc_mac` and
:func:`~cybersecuritykit.symmetric.systems.gcm.gcm_encrypt`. CFB is the full-block
variant (CFB-128 for AES, CFB-64 for DES).
"""

from cybersecuritykit import _validation
from cybersecuritykit.symmetric.core.base import BlockCipher

__all__ = [
    "cbc_decrypt",
    "cbc_encrypt",
    "cfb_decrypt",
    "cfb_encrypt",
    "ctr_decrypt",
    "ctr_encrypt",
    "ecb_decrypt",
    "ecb_encrypt",
    "ofb_decrypt",
    "ofb_encrypt",
    "pkcs7_pad",
    "pkcs7_unpad",
    "repeated_blocks",
]


def _blocks(data: bytes, size: int, name: str) -> list[bytes]:
    _validation.byte_string(data, name)
    if len(data) % size:
        raise ValueError(f"{name} length must be a multiple of {size} bytes")
    return [data[i : i + size] for i in range(0, len(data), size)]


def _iv(cipher: BlockCipher, iv: bytes) -> bytes:
    _validation.byte_string(iv, "iv")
    if len(iv) != cipher.block_size:
        raise ValueError(f"iv must be {cipher.block_size} bytes")
    return iv


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


def ecb_encrypt(cipher: BlockCipher, plaintext: bytes) -> bytes:
    """Electronic codebook: encrypt every block independently.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    plaintext : bytes
        A whole number of blocks (pad with :func:`pkcs7_pad` first).

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0x0123456789ABCDEF)
    >>> symmetric.ecb_encrypt(des, b"Now is t").hex()
    '3fa40e8a984d4815'
    """
    return b"".join(cipher.encrypt(b) for b in _blocks(plaintext, cipher.block_size, "plaintext"))


def ecb_decrypt(cipher: BlockCipher, ciphertext: bytes) -> bytes:
    """Invert :func:`ecb_encrypt`.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    ciphertext : bytes
        A whole number of blocks.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0x0123456789ABCDEF)
    >>> symmetric.ecb_decrypt(des, bytes.fromhex("3fa40e8a984d4815"))
    b'Now is t'
    """
    blocks = _blocks(ciphertext, cipher.block_size, "ciphertext")
    return b"".join(cipher.decrypt(b) for b in blocks)


def cbc_encrypt(cipher: BlockCipher, iv: bytes, plaintext: bytes) -> bytes:
    """Cipher block chaining: :math:`C_i = E_K(P_i \\oplus C_{i-1})`.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    iv : bytes
        One block; must be unpredictable for each message.
    plaintext : bytes
        A whole number of blocks.

    Returns
    -------
    bytes
        The ciphertext, without the IV.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0x0123456789ABCDEF)
    >>> symmetric.cbc_encrypt(des, bytes.fromhex("1234567890abcdef"), b"Now is t").hex()
    'e5c7cdde872bf27c'
    """
    previous = _iv(cipher, iv)
    out = []
    for block in _blocks(plaintext, cipher.block_size, "plaintext"):
        previous = cipher.encrypt(_xor(block, previous))
        out.append(previous)
    return b"".join(out)


def cbc_decrypt(cipher: BlockCipher, iv: bytes, ciphertext: bytes) -> bytes:
    """Invert :func:`cbc_encrypt`: :math:`P_i = D_K(C_i) \\oplus C_{i-1}`.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    iv : bytes
        The IV used to encrypt.
    ciphertext : bytes
        A whole number of blocks.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0x0123456789ABCDEF)
    >>> iv = bytes.fromhex("1234567890abcdef")
    >>> symmetric.cbc_decrypt(des, iv, bytes.fromhex("e5c7cdde872bf27c"))
    b'Now is t'
    """
    previous = _iv(cipher, iv)
    out = []
    for block in _blocks(ciphertext, cipher.block_size, "ciphertext"):
        out.append(_xor(cipher.decrypt(block), previous))
        previous = block
    return b"".join(out)


def _cfb(cipher: BlockCipher, iv: bytes, data: bytes, decrypt: bool) -> bytes:
    register = _iv(cipher, iv)
    _validation.byte_string(data, "data")
    n = cipher.block_size
    out = []
    for i in range(0, len(data), n):
        chunk = data[i : i + n]
        result = _xor(chunk, cipher.encrypt(register))
        out.append(result)
        register = chunk if decrypt else result
    return b"".join(out)


def cfb_encrypt(cipher: BlockCipher, iv: bytes, plaintext: bytes) -> bytes:
    """Full-block cipher feedback: :math:`C_i = P_i \\oplus E_K(C_{i-1})`.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    iv : bytes
        One block.
    plaintext : bytes
        Any length; a final partial block is truncated, not padded.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0x0123456789ABCDEF)
    >>> c = symmetric.cfb_encrypt(des, bytes(8), b"hello")
    >>> symmetric.cfb_decrypt(des, bytes(8), c)
    b'hello'
    """
    return _cfb(cipher, iv, plaintext, decrypt=False)


def cfb_decrypt(cipher: BlockCipher, iv: bytes, ciphertext: bytes) -> bytes:
    """Invert :func:`cfb_encrypt`; only the cipher's encryption direction is used.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    iv : bytes
        The IV used to encrypt.
    ciphertext : bytes
        Any length.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0)
    >>> symmetric.cfb_decrypt(des, bytes(8), symmetric.cfb_encrypt(des, bytes(8), b"abc"))
    b'abc'
    """
    return _cfb(cipher, iv, ciphertext, decrypt=True)


def _ofb(cipher: BlockCipher, iv: bytes, data: bytes) -> bytes:
    register = _iv(cipher, iv)
    _validation.byte_string(data, "data")
    out = []
    for i in range(0, len(data), cipher.block_size):
        register = cipher.encrypt(register)
        out.append(_xor(data[i : i + cipher.block_size], register))
    return b"".join(out)


def ofb_encrypt(cipher: BlockCipher, iv: bytes, plaintext: bytes) -> bytes:
    """Output feedback: XOR with :math:`O_i = E_K(O_{i-1})`, :math:`O_0 = \\mathrm{IV}`.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    iv : bytes
        One block; reusing it reuses the keystream.
    plaintext : bytes
        Any length.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0)
    >>> symmetric.ofb_decrypt(des, bytes(8), symmetric.ofb_encrypt(des, bytes(8), b"abc"))
    b'abc'
    """
    return _ofb(cipher, iv, plaintext)


def ofb_decrypt(cipher: BlockCipher, iv: bytes, ciphertext: bytes) -> bytes:
    """Invert :func:`ofb_encrypt`, which is its own inverse.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    iv : bytes
        The IV used to encrypt.
    ciphertext : bytes
        Any length.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0)
    >>> symmetric.ofb_decrypt(des, bytes(8), b"") == b""
    True
    """
    return _ofb(cipher, iv, ciphertext)


def _ctr(cipher: BlockCipher, counter: bytes, data: bytes) -> bytes:
    n = cipher.block_size
    value = int.from_bytes(_iv(cipher, counter), "big")
    _validation.byte_string(data, "data")
    out = []
    for i in range(0, len(data), n):
        pad = cipher.encrypt(value.to_bytes(n, "big"))
        out.append(_xor(data[i : i + n], pad))
        value = (value + 1) % (1 << (8 * n))
    return b"".join(out)


def ctr_encrypt(cipher: BlockCipher, counter: bytes, plaintext: bytes) -> bytes:
    """Counter mode: XOR with :math:`E_K(T + i)`, the counter incremented mod :math:`2^n`.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    counter : bytes
        The initial counter block; never reuse a counter under one key.
    plaintext : bytes
        Any length.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0)
    >>> symmetric.ctr_decrypt(des, bytes(8), symmetric.ctr_encrypt(des, bytes(8), b"abc"))
    b'abc'
    """
    return _ctr(cipher, counter, plaintext)


def ctr_decrypt(cipher: BlockCipher, counter: bytes, ciphertext: bytes) -> bytes:
    """Invert :func:`ctr_encrypt`, which is its own inverse.

    Parameters
    ----------
    cipher : BlockCipher
        The block cipher.
    counter : bytes
        The initial counter block used to encrypt.
    ciphertext : bytes
        Any length.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> des = symmetric.des_cipher(0)
    >>> len(symmetric.ctr_decrypt(des, bytes(8), bytes(5)))
    5
    """
    return _ctr(cipher, counter, ciphertext)


def _check_block_size(block_size: int) -> None:
    _validation.integer(block_size, "block_size", minimum=1)
    if block_size > 255:
        raise ValueError("block_size must be between 1 and 255")


def pkcs7_pad(message: bytes, block_size: int) -> bytes:
    """Append :math:`p` bytes of value :math:`p`, :math:`1 \\le p \\le` ``block_size`` (RFC 5652).

    Parameters
    ----------
    message : bytes
        Any length.
    block_size : int
        Block length in bytes, 1 to 255.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.pkcs7_pad(b"YELLOW SUBMARINE", 20)
    b'YELLOW SUBMARINE\\x04\\x04\\x04\\x04'
    """
    _validation.byte_string(message, "message")
    _check_block_size(block_size)
    p = block_size - len(message) % block_size
    return message + bytes([p]) * p


def pkcs7_unpad(padded: bytes, block_size: int) -> bytes:
    """Strip PKCS #7 padding, raising ``ValueError`` if it is malformed.

    That error is exactly the one bit a padding oracle leaks; see
    :func:`~cybersecuritykit.symmetric.systems.padding_oracle.padding_oracle_attack`.

    Parameters
    ----------
    padded : bytes
        A whole number of blocks.
    block_size : int
        Block length in bytes.

    Returns
    -------
    bytes

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.pkcs7_unpad(b"ICE ICE BABY\\x04\\x04\\x04\\x04", 16)
    b'ICE ICE BABY'
    """
    _validation.byte_string(padded, "padded")
    _check_block_size(block_size)
    if not padded or len(padded) % block_size:
        raise ValueError("invalid padding: length is not a positive multiple of the block size")
    p = padded[-1]
    if not 1 <= p <= block_size or padded[-p:] != bytes([p]) * p:
        raise ValueError("invalid padding")
    return padded[:-p]


def repeated_blocks(ciphertext: bytes, block_size: int) -> int:
    """Count ciphertext blocks equal to an earlier block: ECB's fingerprint.

    Parameters
    ----------
    ciphertext : bytes
        A whole number of blocks.
    block_size : int
        Block length in bytes.

    Returns
    -------
    int

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.repeated_blocks(b"ABABABAB", 2)
    3
    """
    _validation.integer(block_size, "block_size", minimum=1)
    blocks = _blocks(ciphertext, block_size, "ciphertext")
    return len(blocks) - len(set(blocks))
