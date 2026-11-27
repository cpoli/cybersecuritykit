"""Least squares by the normal equations, for small decoding problems."""

from collections.abc import Sequence


def least_squares(rows: Sequence[Sequence[float]], y: Sequence[float]) -> tuple[float, ...]:
    """Minimise :math:`\\|X\\beta - y\\|_2` for a full-column-rank ``rows`` matrix.

    Solves :math:`X^T X \\beta = X^T y` by Gaussian elimination with partial
    pivoting. Raises ``ValueError`` when the columns are linearly dependent.
    """
    m = len(rows[0])
    a = [[sum(r[i] * r[j] for r in rows) for j in range(m)] for i in range(m)]
    b = [sum(r[i] * v for r, v in zip(rows, y, strict=False)) for i in range(m)]
    for col in range(m):
        pivot = max(range(col, m), key=lambda i: abs(a[i][col]))
        if abs(a[pivot][col]) < 1e-9:
            raise ValueError("the design matrix is singular")
        a[col], a[pivot] = a[pivot], a[col]
        b[col], b[pivot] = b[pivot], b[col]
        for i in range(col + 1, m):
            factor = a[i][col] / a[col][col]
            for j in range(col, m):
                a[i][j] -= factor * a[col][j]
            b[i] -= factor * b[col]
    beta = [0.0] * m
    for i in reversed(range(m)):
        beta[i] = (b[i] - sum(a[i][j] * beta[j] for j in range(i + 1, m))) / a[i][i]
    return tuple(beta)
