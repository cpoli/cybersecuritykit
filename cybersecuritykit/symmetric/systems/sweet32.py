"""Sweet32: birthday attacks on 64-bit block ciphers in CBC (2016).

K. Bhargavan and G. Leurent, "On the practical (in-)security of 64-bit
block ciphers: collision attacks on HTTP over TLS and OpenVPN", *ACM CCS
2016*, 456-467, https://doi.org/10.1145/2976749.2978423. In CBC,
:math:`C_i = E_K(P_i \\oplus C_{i-1})`, so two equal ciphertext blocks
:math:`C_i = C_j` give

.. math::

    P_i \\oplus P_j = C_{i-1} \\oplus C_{j-1},

and if one of the two plaintexts is known the other falls out. Among
:math:`N` blocks of :math:`n` bits about :math:`N(N-1)/2^{n+1}`
collisions occur, so they appear after roughly :math:`2^{n/2}` blocks:
32 GB for 3DES or Blowfish, which a browser can be made to send. Here the
block is 24 bits (a toy Feistel cipher), so a collision needs only a few
thousand blocks, and the "traffic" interleaves a repeated secret with known
filler blocks, as a cookie repeated in many requests.
"""

import random
from collections import defaultdict

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import BlockCipher, Sweet32Result
from cybersecuritykit.symmetric.systems.modes import cbc_encrypt

__all__ = ["sweet32_attack"]


def sweet32_attack(
    cipher: BlockCipher, secret: bytes, blocks: int, seed: int = DEFAULT_SEED
) -> Sweet32Result:
    """Encrypt ``blocks`` CBC blocks mixing a secret block with known ones, then use collisions.

    Parameters
    ----------
    cipher : BlockCipher
        A short-block cipher, e.g. ``feistel_cipher(keys, half_bits=12)``.
    secret : bytes
        One block, sent at every even position.
    blocks : int
        Total number of blocks, at least 2; odd positions hold random
        blocks the attacker knows.
    seed : int, optional
        Seed of the IV and the known blocks.

    Returns
    -------
    Sweet32Result

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> cipher = symmetric.feistel_cipher(symmetric.feistel_round_keys(8, 8), 8)
    >>> symmetric.sweet32_attack(cipher, b"pw", blocks=2000).secret
    b'pw'
    """
    n = cipher.block_size
    _validation.byte_string(secret, "secret")
    if len(secret) != n:
        raise ValueError(f"secret must be one {n}-byte block")
    _validation.integer(blocks, "blocks", minimum=2)
    _validation.seed(seed)
    rng = random.Random(seed)
    iv = rng.randbytes(n)
    plain = [secret if i % 2 == 0 else rng.randbytes(n) for i in range(blocks)]
    ciphertext = cbc_encrypt(cipher, iv, b"".join(plain))
    chain = [iv] + [ciphertext[i : i + n] for i in range(0, len(ciphertext), n)]
    seen: defaultdict[bytes, list[int]] = defaultdict(list)
    for i in range(blocks):
        seen[chain[i + 1]].append(i)
    collisions = 0
    recovered = None
    for positions in seen.values():
        collisions += len(positions) * (len(positions) - 1) // 2
        secrets = [i for i in positions if i % 2 == 0]
        known = [i for i in positions if i % 2]
        if secrets and known:
            i, j = secrets[0], known[0]
            recovered = bytes(
                a ^ b ^ c for a, b, c in zip(plain[j], chain[i], chain[j], strict=True)
            )
    expected = blocks * (blocks - 1) / 2 ** (8 * n + 1)
    return Sweet32Result(blocks, collisions, expected, recovered)
