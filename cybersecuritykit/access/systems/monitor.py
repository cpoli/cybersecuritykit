"""Anderson's reference monitor (1972).

J. P. Anderson, *Computer Security Technology Planning Study*, ESD-TR-73-51,
Vol. I, Electronic Systems Division, USAF (October 1972). Every reference by
a subject to an object passes through one *reference validation mechanism*
that consults the policy. Anderson asked three things of it: it must be
tamper-proof, always invoked (complete mediation), and small enough to be
verified. The monitor here checks complete mediation: requests that arrive
on a path it does not mediate go through unchecked and leave no audit trail.
"""

from collections.abc import Iterable, Sequence

from cybersecuritykit.access.core.base import AccessMatrix, AccessRequest, MediationResult
from cybersecuritykit.access.systems.matrix import matrix_allows
from cybersecuritykit.access.utils.checks import labels, request

__all__ = ["reference_monitor"]


def reference_monitor(
    matrix: AccessMatrix,
    requests: Sequence[AccessRequest],
    mediated: Iterable[str] = ("syscall",),
) -> MediationResult:
    """Run a trace of requests past a monitor enforcing ``matrix``.

    Parameters
    ----------
    matrix : AccessMatrix
        The policy.
    requests : sequence of AccessRequest
        The trace, in order.
    mediated : iterable of str, optional
        The paths the monitor sits on.

    Returns
    -------
    MediationResult

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> m = access.access_matrix({("bob", "payroll"): {"read"}})
    >>> trace = [access.AccessRequest("bob", "payroll", "write", path="dma")]
    >>> access.reference_monitor(m, trace).violations
    1
    """
    paths = labels(mediated, "path")
    decisions: list[bool] = []
    audit: list[AccessRequest] = []
    bypassed = violations = 0
    for r in requests:
        request(r)
        allowed = matrix_allows(matrix, r.subject, r.obj, r.right)
        if r.path in paths:
            audit.append(r)
            decisions.append(allowed)
        else:
            bypassed += 1
            violations += not allowed
            decisions.append(True)
    return MediationResult(
        decisions=tuple(decisions), audit=tuple(audit), bypassed=bypassed, violations=violations
    )
