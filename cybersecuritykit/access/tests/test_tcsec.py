"""Orange Book evaluation classes from system features, via cybersecuritykit.access."""

import pytest

import cybersecuritykit as csk

access = csk.access

C2 = {"discretionary_access_control", "identification_authentication", "object_reuse", "audit"}


def test_a_system_with_nothing_is_minimal_protection():
    rating = access.tcsec_rating(set())
    assert rating.rating == "D" and rating.satisfied == () and rating.next_class == "C1"
    assert set(rating.missing) == {"discretionary_access_control", "identification_authentication"}


def test_a_typical_commercial_system_of_the_eighties_rates_c2():
    rating = access.tcsec_rating(C2)
    assert rating.rating == "C2" and rating.next_class == "B1"
    assert set(rating.missing) == {"labels", "mandatory_access_control", "informal_policy_model"}
    assert set(rating.satisfied) == C2


def test_classes_are_cumulative_so_a_gap_caps_the_rating():
    # Mandatory controls without audit cannot reach B1: C2's audit is missing.
    rating = access.tcsec_rating(
        C2 - {"audit"} | {"labels", "mandatory_access_control", "informal_policy_model"}
    )
    assert rating.rating == "C1" and rating.missing == ("audit",)


def test_every_feature_reaches_verified_design():
    everything = {f for _, features in access.TCSEC_REQUIREMENTS for f in features}
    rating = access.tcsec_rating(everything)
    assert rating.rating == "A1" and rating.missing == () and rating.next_class is None
    assert [name for name, _ in access.TCSEC_REQUIREMENTS] == ["C1", "C2", "B1", "B2", "B3", "A1"]


def test_unknown_features_are_rejected():
    with pytest.raises(ValueError, match="unknown"):
        access.tcsec_rating({"firewall"})
