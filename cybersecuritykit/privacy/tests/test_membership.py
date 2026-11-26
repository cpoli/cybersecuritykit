"""Membership inference with shadow models (Shokri et al., 2017)."""

import pytest

import cybersecuritykit as csk

privacy = csk.privacy

MEMBERS = privacy.synthetic_records(120, seed=1)
OUTSIDERS = privacy.synthetic_records(120, seed=2)


def test_records_are_binary_and_seeded():
    assert len(MEMBERS.features) == len(MEMBERS.labels) == 120
    assert all(set(x) <= {0, 1} and len(x) == 8 for x in MEMBERS.features)
    assert set(MEMBERS.labels) == {0, 1}
    assert privacy.synthetic_records(120, seed=1) == MEMBERS


def test_histogram_confidence_by_hand():
    data = privacy.LabeledRecords(((0, 1), (0, 1), (0, 1), (1, 1)), (1, 1, 0, 0))
    model = privacy.train_histogram(data, smoothing=1.0)
    # Cell (0, 1) holds two 1s and one 0: (2 + 1) / (3 + 2).
    assert abs(privacy.model_confidence(model, (0, 1), 1) - 0.6) < 1e-12
    assert abs(privacy.model_confidence(model, (0, 1), 0) - 0.4) < 1e-12
    assert privacy.model_confidence(model, (1, 0), 1) == 0.5


def test_shadow_models_learn_to_recognise_members():
    model = privacy.train_histogram(MEMBERS, smoothing=0.5)
    attack = privacy.membership_inference(model, MEMBERS, OUTSIDERS, shadows=4, seed=3)
    assert attack.advantage > 0.3 and attack.accuracy > 0.65
    assert 0 < attack.threshold < 1
    assert len(attack.member_scores) == len(attack.outsider_scores) == 120
    assert sum(attack.member_scores) > sum(attack.outsider_scores)


def test_laplace_noise_in_the_histogram_blunts_the_attack():
    plain = privacy.train_histogram(MEMBERS, smoothing=0.5)
    noisy = privacy.train_histogram(MEMBERS, smoothing=0.5, epsilon=0.1, seed=4)
    assert noisy.epsilon == 0.1 and plain.epsilon is None
    a_plain = privacy.membership_inference(plain, MEMBERS, OUTSIDERS, seed=3)
    a_noisy = privacy.membership_inference(noisy, MEMBERS, OUTSIDERS, seed=3)
    assert a_noisy.advantage < a_plain.advantage / 2


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda: privacy.synthetic_records(0), ValueError),
        (lambda: privacy.synthetic_records(5, features=1), ValueError),
        (lambda: privacy.train_histogram(MEMBERS, smoothing=0.0), ValueError),
        (lambda: privacy.train_histogram(MEMBERS, epsilon=0.0), ValueError),
        (lambda: privacy.train_histogram(privacy.LabeledRecords((), ())), ValueError),
        (lambda: privacy.train_histogram(privacy.LabeledRecords(((0, 2),), (1,))), ValueError),
        (lambda: privacy.train_histogram(privacy.LabeledRecords(((0, 1),), (2,))), ValueError),
        (
            lambda: privacy.model_confidence(privacy.train_histogram(MEMBERS), (0, 1), 1),
            ValueError,
        ),
        (
            lambda: privacy.model_confidence(privacy.train_histogram(MEMBERS), (0,) * 8, 2),
            ValueError,
        ),
        (
            lambda: privacy.train_histogram(privacy.synthetic_records(3, features=17), epsilon=1.0),
            ValueError,
        ),
        (
            lambda: privacy.membership_inference(
                privacy.train_histogram(MEMBERS), MEMBERS, OUTSIDERS, shadows=0
            ),
            ValueError,
        ),
    ],
)
def test_membership_rejects_bad_input(call, error):
    with pytest.raises(error):
        call()
