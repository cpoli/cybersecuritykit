"""Linear cryptanalysis (1993), on Heys's toy SPN.

M. Matsui, "Linear cryptanalysis method for DES cipher", *EUROCRYPT '93*,
LNCS 765, 386-397 (1994), https://doi.org/10.1007/3-540-48285-7_33, taught
through H. M. Heys's 2002 tutorial. An S-box approximation
:math:`a \\cdot X = b \\cdot S(X)` holds with bias
:math:`\\varepsilon = L[a][b] / 16`, where the linear approximation table
:math:`L[a][b] = \\#\\{x : a \\cdot x = b \\cdot S(x)\\} - 8`. By Matsui's
piling-up lemma, :math:`n` independent approximations combine to

.. math::

    \\varepsilon = 2^{n-1} \\prod_{i=1}^{n} \\varepsilon_i,

and Heys's four S-box approximation through three rounds,
:math:`P_5 \\oplus P_7 \\oplus P_8 \\oplus U_{4,6} \\oplus U_{4,8}
\\oplus U_{4,14} \\oplus U_{4,16} = 0`, has :math:`|\\varepsilon| = 1/32`.
Guess the 8 last-round key bits over the two S-boxes that feed
:math:`U_4`, decrypt one layer for every known plaintext, and keep the
guess whose parity bias is largest; about :math:`\\varepsilon^{-2}` texts
suffice.
"""

import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.symmetric.core.base import KeyRecoveryResult
from cybersecuritykit.symmetric.systems.differential import check_round_keys, check_sbox
from cybersecuritykit.symmetric.systems.spn import HEYS_SBOX, spn_encrypt

__all__ = ["linear_approximation_table", "linear_attack"]

_INVERSE = tuple(HEYS_SBOX.index(y) for y in range(16))
_INPUT_MASK = 0x0B00
_OUTPUT_MASK = 0x0505


def _parity(x: int) -> int:
    return x.bit_count() & 1


def linear_approximation_table(sbox: Sequence[int]) -> tuple[tuple[int, ...], ...]:
    """The linear approximation table of a 4-bit S-box.

    Parameters
    ----------
    sbox : sequence of int
        A permutation of 0..15.

    Returns
    -------
    tuple of tuple of int
        ``table[a][b]`` is the number of :math:`x` with
        :math:`a \\cdot x = b \\cdot S(x)`, minus 8.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> symmetric.linear_approximation_table(symmetric.HEYS_SBOX)[0xB][0x4]
    4
    """
    s = check_sbox(sbox)
    return tuple(
        tuple(sum(_parity(a & x) == _parity(b & s[x]) for x in range(16)) - 8 for b in range(16))
        for a in range(16)
    )


def linear_attack(
    round_keys: Sequence[int], known_plaintexts: int = 10000, seed: int = DEFAULT_SEED
) -> KeyRecoveryResult:
    """Recover 8 bits of the last round key with Heys's linear approximation.

    Parameters
    ----------
    round_keys : sequence of int
        The victim's five 16-bit round keys (4 rounds); only used to encrypt.
    known_plaintexts : int, optional
        Random known plaintexts.
    seed : int, optional
        Seed of the plaintexts.

    Returns
    -------
    KeyRecoveryResult
        ``partial_key`` estimates ``round_keys[4] & 0x0F0F``; scores are
        absolute biases.

    Examples
    --------
    >>> from cybersecuritykit import symmetric
    >>> keys = symmetric.spn_round_keys(4, seed=11)
    >>> symmetric.linear_attack(keys).partial_key == keys[4] & 0x0F0F
    True
    """
    keys = check_round_keys(round_keys)
    _validation.integer(known_plaintexts, "known_plaintexts", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    # Only the two targeted ciphertext nibbles and the plaintext parity matter.
    histogram = [0] * 512
    for _ in range(known_plaintexts):
        p = rng.getrandbits(16)
        c = spn_encrypt(p, keys)
        histogram[((c >> 4 & 0xF0) | (c & 0xF)) << 1 | _parity(p & _INPUT_MASK)] += 1
    scores = []
    for guess in range(256):
        k2, k4 = guess >> 4, guess & 0xF
        zero = 0
        for cell, count in enumerate(histogram):
            if count:
                c2, c4 = cell >> 5, cell >> 1 & 0xF
                u = _INVERSE[c2 ^ k2] << 8 | _INVERSE[c4 ^ k4]
                zero += count * (_parity(u & _OUTPUT_MASK) == cell & 1)
        scores.append(abs(zero / known_plaintexts - 0.5))
    best = max(range(256), key=scores.__getitem__)
    return KeyRecoveryResult((best >> 4) << 8 | (best & 0xF), tuple(scores), known_plaintexts)
