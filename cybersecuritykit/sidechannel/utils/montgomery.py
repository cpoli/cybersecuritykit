r"""Montgomery multiplication with its data-dependent final subtraction.

The *extra reduction* of Montgomery's algorithm (Montgomery, 1985) is the
timing leak behind Kocher's attack and Brumley and Boneh's remote attack:
whether it runs depends on the operands, so counting it leaks exponent bits
and the size of the base modulo a secret prime. Every value here is in
Montgomery form :math:`\bar x = x R \bmod n` with :math:`R = 2^k`, :math:`k`
the bit length of :math:`n`.
"""

__all__: list[str] = ["from_montgomery", "montgomery_power", "montgomery_product", "to_montgomery"]


def to_montgomery(x: int, n: int) -> int:
    r"""Map :math:`x` to its Montgomery form :math:`x R \bmod n`."""
    return (x << n.bit_length()) % n


def from_montgomery(x: int, n: int) -> int:
    r"""Map a Montgomery form back: :math:`\bar x R^{-1} \bmod n`."""
    return montgomery_product(x, 1, n)[0]


def montgomery_product(a: int, b: int, n: int) -> tuple[int, bool]:
    r"""Montgomery product :math:`a b R^{-1} \bmod n` and whether the extra reduction ran.

    Parameters
    ----------
    a, b : int
        Operands in :math:`[0, n)`.
    n : int
        Odd modulus.

    Returns
    -------
    tuple of int and bool
        The product and the extra-reduction flag.

    Examples
    --------
    >>> from cybersecuritykit.sidechannel.utils.montgomery import montgomery_product
    >>> value, extra = montgomery_product(5, 7, 11)
    >>> value == 5 * 7 * pow(16, -1, 11) % 11
    True
    """
    k = n.bit_length()
    r = 1 << k
    n_prime = (-pow(n, -1, r)) % r
    t = a * b
    u = (t + ((t * n_prime) % r) * n) >> k
    if u >= n:
        return u - n, True
    return u, False


def montgomery_power(base: int, exponent: int, n: int) -> tuple[int, str, int]:
    """Left-to-right square-and-multiply on Montgomery forms.

    Parameters
    ----------
    base : int
        Base in Montgomery form.
    exponent : int
        Exponent, at least 1; its leading bit is consumed by loading ``base``.
    n : int
        Odd modulus.

    Returns
    -------
    tuple of int, str and int
        The power in Montgomery form, the operation sequence (``"S"`` for a
        square, ``"M"`` for a multiply) and the number of extra reductions.

    Examples
    --------
    >>> from cybersecuritykit.sidechannel.utils import montgomery as m
    >>> value, ops, extras = m.montgomery_power(m.to_montgomery(3, 101), 0b101, 101)
    >>> m.from_montgomery(value, 101) == pow(3, 5, 101), ops
    (True, 'SSM')
    """
    x, ops, extras = base, "", 0
    for bit in bin(exponent)[3:]:
        x, extra = montgomery_product(x, x, n)
        ops, extras = ops + "S", extras + extra
        if bit == "1":
            x, extra = montgomery_product(x, base, n)
            ops, extras = ops + "M", extras + extra
    return x, ops, extras
