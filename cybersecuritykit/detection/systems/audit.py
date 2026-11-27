"""Denning's intrusion-detection model on a synthetic audit trail.

Denning (1987) proposed that intrusions show up as abnormal use of a
system, so a monitor can keep a statistical profile per subject and metric
and flag observations that fall outside it. Her mean-and-standard-deviation
model flags :math:`x` when :math:`|x - \\bar x| > d\\,s`; by Chebyshev's
inequality a normal observation is flagged with probability at most
:math:`1/d^2`, whatever the distribution.

The audit trail is synthetic: each user has habits (login hour, CPU, files
opened), and a masquerader who borrows the account logs in at night, opens
many files and fails to log in first.
"""

import random
import statistics
from collections.abc import Iterable, Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.detection.core.base import AuditRecord, DenningResult, Profile
from cybersecuritykit.detection.systems.roc import confusion

__all__ = ["AUDIT_METRICS", "audit_log", "denning_model"]

AUDIT_METRICS = ("hour", "cpu", "files", "failures")
"""The numeric :class:`~cybersecuritykit.detection.core.base.AuditRecord` fields profiled."""


def audit_log(
    users: int = 8,
    days: int = 20,
    *,
    masquerades: int = 0,
    attack_from: int = 0,
    seed: int = DEFAULT_SEED,
) -> tuple[AuditRecord, ...]:
    """One login session per user per day, a few of them by a masquerader.

    Parameters
    ----------
    users : int, optional
        Accounts ``user00`` onwards, 1 to 100.
    days : int, optional
        Days in the trail, at least 1.
    masquerades : int, optional
        Sessions replaced by a masquerader's, chosen at random among the days
        from ``attack_from`` on.
    attack_from : int, optional
        First day a masquerade may happen; earlier days are clean training data.
    seed : int, optional
        Seed of the habits and the sessions.

    Returns
    -------
    tuple of AuditRecord
        Ordered by day, then user.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> log = detection.audit_log(4, 10, masquerades=2, attack_from=5, seed=1)
    >>> len(log), sum(record.is_attack for record in log)
    (40, 2)
    """
    _validation.integer(users, "users", minimum=1)
    _validation.integer(days, "days", minimum=1)
    _validation.integer(masquerades, "masquerades")
    _validation.integer(attack_from, "attack_from")
    _validation.seed(seed)
    if users > 100:
        raise ValueError("users must be at most 100")
    slots = [(day, user) for day in range(attack_from, days) for user in range(users)]
    if masquerades > len(slots):
        raise ValueError("masquerades exceeds the sessions from attack_from on")
    rng = random.Random(seed)
    habits = [
        (rng.uniform(8.0, 11.0), rng.uniform(20.0, 60.0), rng.uniform(10.0, 40.0))
        for _ in range(users)
    ]
    attacked = set(rng.sample(slots, masquerades))
    records = []
    for day in range(days):
        for user, (hour, cpu, files) in enumerate(habits):
            name = f"user{user:02d}"
            if (day, user) in attacked:
                records.append(
                    AuditRecord(
                        day,
                        name,
                        rng.uniform(0.0, 5.0),
                        cpu * rng.uniform(2.0, 4.0),
                        round(files * rng.uniform(3.0, 6.0)),
                        rng.randint(2, 6),
                        "masquerader",
                    )
                )
            else:
                records.append(
                    AuditRecord(
                        day,
                        name,
                        min(23.9, max(0.0, rng.gauss(hour, 1.0))),
                        max(0.0, rng.gauss(cpu, 0.15 * cpu)),
                        max(0, round(rng.gauss(files, 0.2 * files))),
                        int(rng.random() < 0.1),
                    )
                )
    return tuple(records)


def _check_records(values: Iterable[AuditRecord], name: str) -> tuple[AuditRecord, ...]:
    records = tuple(values)
    for record in records:
        if not isinstance(record, AuditRecord):
            raise TypeError(f"{name} must hold AuditRecord entries")
    return records


def denning_model(
    train: Iterable[AuditRecord],
    test: Iterable[AuditRecord],
    *,
    d: float = 4.0,
    metrics: Sequence[str] = AUDIT_METRICS,
) -> DenningResult:
    """Profile each user from ``train`` and flag the outliers in ``test``.

    A test session is flagged when any profiled metric lies outside
    ``mean ± d·std``, or when its user has no profile at all.

    Parameters
    ----------
    train : iterable of AuditRecord
        Sessions assumed normal; at least two per user.
    test : iterable of AuditRecord
        Sessions to judge.
    d : float, optional
        Interval half-width in standard deviations.
    metrics : sequence of str, optional
        Subset of :data:`AUDIT_METRICS`.

    Returns
    -------
    DenningResult

    References
    ----------
    D. E. Denning, "An intrusion-detection model", *IEEE Transactions on
    Software Engineering* SE-13(2), 222-232, 1987.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> log = detection.audit_log(4, 20, masquerades=3, attack_from=10, seed=1)
    >>> result = detection.denning_model(log[:40], log[40:])
    >>> result.confusion.tp
    3
    """
    training = _check_records(train, "train")
    testing = _check_records(test, "test")
    _validation.positive(d, "d")
    chosen = tuple(metrics)
    if not chosen or any(metric not in AUDIT_METRICS for metric in chosen):
        raise ValueError(f"metrics must be a non-empty subset of {AUDIT_METRICS}")
    sessions: dict[str, list[AuditRecord]] = {}
    for record in training:
        sessions.setdefault(record.user, []).append(record)
    if not sessions:
        raise ValueError("train must not be empty")
    profiles: dict[tuple[str, str], Profile] = {}
    for user, history in sorted(sessions.items()):
        if len(history) < 2:
            raise ValueError(f"{user} needs at least two training sessions")
        for metric in chosen:
            values = [float(getattr(record, metric)) for record in history]
            profiles[user, metric] = Profile(
                user, metric, statistics.fmean(values), statistics.pstdev(values), len(values)
            )
    flagged = []
    for record in testing:
        if record.user not in sessions:
            flagged.append(record)
            continue
        for metric in chosen:
            low, high = profiles[record.user, metric].bounds(d)
            if not low <= getattr(record, metric) <= high:
                flagged.append(record)
                break
    marked = set(map(id, flagged))
    return DenningResult(
        tuple(profiles.values()),
        d,
        tuple(flagged),
        confusion([id(r) in marked for r in testing], [r.is_attack for r in testing]),
    )
