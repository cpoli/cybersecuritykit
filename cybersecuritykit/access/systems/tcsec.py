"""The Trusted Computer System Evaluation Criteria, the Orange Book (1985).

U.S. Department of Defense, *Trusted Computer System Evaluation Criteria*,
DoD 5200.28-STD (December 1985; first issued as CSC-STD-001-83 in 1983).
The criteria turned the reference monitor and Bell-LaPadula into a
procurement standard: seven classes from D (minimal protection) through C1,
C2, B1, B2, B3 to A1 (verified design), each adding requirements to the one
below. The table here keeps one short feature name per added requirement, a
coarse summary of the criteria's security policy, accountability and
assurance sections; a real evaluation also judged documentation and
testing against each class.
"""

from collections.abc import Iterable

from cybersecuritykit.access.core.base import TCSECRating
from cybersecuritykit.access.utils.checks import labels

__all__ = ["TCSEC_REQUIREMENTS", "tcsec_rating"]

TCSEC_REQUIREMENTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("C1", ("discretionary_access_control", "identification_authentication")),
    ("C2", ("object_reuse", "audit")),
    ("B1", ("labels", "mandatory_access_control", "informal_policy_model")),
    (
        "B2",
        (
            "formal_policy_model",
            "covert_storage_analysis",
            "trusted_path",
            "configuration_management",
        ),
    ),
    ("B3", ("reference_monitor", "trusted_recovery", "covert_timing_analysis")),
    ("A1", ("formal_verification", "trusted_distribution")),
)
"""Each class above D and the features it adds to the class below."""


def tcsec_rating(features: Iterable[str]) -> TCSECRating:
    """The highest class whose cumulative requirements ``features`` meet.

    Raises
    ------
    ValueError
        A feature that is not in :data:`TCSEC_REQUIREMENTS`.

    Examples
    --------
    >>> from cybersecuritykit import access
    >>> access.tcsec_rating({"discretionary_access_control", "identification_authentication"})
    TCSECRating(rating='C1', satisfied=('discretionary_access_control', \
'identification_authentication'), missing=('audit', 'object_reuse'), next_class='C2')
    """
    have = labels(features, "feature")
    known = {f for _, added in TCSEC_REQUIREMENTS for f in added}
    if have - known:
        raise ValueError(f"unknown features {sorted(have - known)}")
    rating = "D"
    satisfied: list[str] = []
    for name, added in TCSEC_REQUIREMENTS:
        missing = sorted(set(added) - have)
        if missing:
            return TCSECRating(rating, tuple(sorted(satisfied)), tuple(missing), name)
        rating = name
        satisfied.extend(added)
    return TCSECRating(rating, tuple(sorted(satisfied)), (), None)
