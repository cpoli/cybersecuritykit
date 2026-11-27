"""Hardy's confused deputy (1988).

N. Hardy, "The confused deputy (or why capabilities might have been
invented)", *ACM SIGOPS Operating Systems Review* 22(4), 36-38 (1988),
doi:10.1145/54289.871709. A compiler at Tymshare ran with a "home files"
licence so it could write a statistics file in its own directory, SYSX. A
user asked it to write debugging output to ``SYSX/BILL``, the billing file,
and it did: the compiler served two masters with one bag of authority. With
access control lists a program cannot tell on whose behalf it uses a right;
with capabilities the caller hands over the authority to name the output,
so a request the caller could not make itself fails. Smart-contract
platforms rediscovered the problem; see blockchainkit's history of
capability-based security.
"""

from cybersecuritykit.access.core.base import AccessMatrix, DeputyResult
from cybersecuritykit.access.systems.matrix import access_matrix, matrix_allows

__all__ = ["confused_deputy", "hardy_matrix"]

_MODES = ("acl", "capability")


def hardy_matrix() -> AccessMatrix:
    """Hardy's scenario: a user, a compiler, its directory SYSX and the user's file.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> sorted(access.hardy_matrix().objects)
    ['SYSX/BILL', 'SYSX/STAT', 'compiler', 'user/out']
    """
    return access_matrix(
        {
            ("user", "compiler"): {"execute"},
            ("user", "user/out"): {"read", "write"},
            ("compiler", "user/out"): {"write"},  # the user lets it write its output
            ("compiler", "SYSX/STAT"): {"write"},  # the home-files licence
            ("compiler", "SYSX/BILL"): {"write"},
        }
    )


def confused_deputy(
    matrix: AccessMatrix, caller: str, deputy: str, target: str, mode: str = "acl"
) -> DeputyResult:
    """Ask ``deputy`` to write to ``target`` for ``caller``.

    Under ``"acl"`` the deputy checks its own rights (ambient authority);
    under ``"capability"`` it uses only the capability for ``target`` that
    the caller passes, so it can write only what the caller could.

    Raises
    ------
    PermissionError
        ``caller`` may not execute ``deputy``.
    ValueError
        Unknown ``mode``.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.confused_deputy(access.hardy_matrix(), "user", "compiler", "SYSX/BILL").misused
    True
    """
    if mode not in _MODES:
        raise ValueError(f"mode must be one of {_MODES}")
    if not matrix_allows(matrix, caller, deputy, "execute"):
        raise PermissionError(f"{caller} may not execute {deputy}")
    caller_may = matrix_allows(matrix, caller, target, "write")
    if mode == "acl":
        written = matrix_allows(matrix, deputy, target, "write")
        return DeputyResult(written, target, "deputy", written and not caller_may)
    return DeputyResult(caller_may, target, "caller", False)
