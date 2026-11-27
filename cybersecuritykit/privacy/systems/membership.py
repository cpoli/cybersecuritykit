r"""Membership inference against a trained model with shadow models (2017).

R. Shokri, M. Stronati, C. Song and V. Shmatikov, "Membership inference
attacks against machine learning models", *IEEE Symposium on Security and
Privacy* (2017), 3-18. A model that has memorised its training set is more
confident on the records it saw. The attacker, with only query access,
trains *shadow models* on data from the same distribution, where it knows
who is in and who is out, and learns from them how a member's confidence
differs from an outsider's. It then applies that rule to the target:

.. math:: \text{member}(x, y) \iff \Pr_{\text{model}}[y \mid x] > \tau.

The teaching version replaces the neural networks with a lookup-table
(histogram) classifier, an extreme memoriser, and the paper's attack model
with a single confidence threshold :math:`\tau` fitted on the shadows. The
defence is a differentially private histogram: Laplace noise on every cell
count (sensitivity 1 per cell, since a record lands in exactly one cell).

The records are synthetic: uniform binary features labelled by a fixed
majority rule with 20% label noise.
"""

import itertools
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import HistogramModel, LabeledRecords, MembershipAttack

__all__ = ["membership_inference", "model_confidence", "synthetic_records", "train_histogram"]

_LABEL_NOISE = 0.2
_MAX_NOISY_WIDTH = 16


def synthetic_records(size: int, seed: int = DEFAULT_SEED, *, features: int = 8) -> LabeledRecords:
    """Draw records labelled by the majority of their first three features, 20% flipped.

    Parameters
    ----------
    size : int
        Number of records, at least 1.
    seed : int
    features : int
        Binary features per record, at least 2.

    Returns
    -------
    LabeledRecords

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> len(privacy.synthetic_records(5, seed=1).features[0])
    8
    """
    _validation.integer(size, "size", minimum=1)
    _validation.integer(features, "features", minimum=2)
    _validation.seed(seed)
    rng = random.Random(seed)
    rows = []
    labels = []
    for _ in range(size):
        x = tuple(rng.randint(0, 1) for _ in range(features))
        label = int(2 * sum(x[:3]) > min(3, features))
        if rng.random() < _LABEL_NOISE:
            label = 1 - label
        rows.append(x)
        labels.append(label)
    return LabeledRecords(tuple(rows), tuple(labels))


def train_histogram(
    records: LabeledRecords,
    *,
    smoothing: float = 1.0,
    epsilon: float | None = None,
    seed: int = DEFAULT_SEED,
) -> HistogramModel:
    """Count labels per feature vector, optionally with Laplace noise.

    Parameters
    ----------
    records : LabeledRecords
        At least one record, binary features and labels.
    smoothing : float
        Additive smoothing, positive.
    epsilon : float or None
        When set, each of the :math:`2^{d+1}` counts (seen or not) gets
        :math:`\\mathrm{Lap}(1/\\varepsilon)` noise and is clipped at zero;
        at most 16 features.
    seed : int
        Seed of the noise.

    Returns
    -------
    HistogramModel

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> data = privacy.LabeledRecords(((0, 1), (0, 1)), (1, 1))
    >>> privacy.train_histogram(data).cells
    (((0, 1), (0.0, 2.0)),)
    """
    _validation.positive(smoothing, "smoothing")
    if epsilon is not None:
        _validation.positive(epsilon, "epsilon")
    _validation.seed(seed)
    if not records.features:
        raise ValueError("records must not be empty")
    if any(v not in (0, 1) for x in records.features for v in x):
        raise ValueError("features must be 0 or 1")
    if any(y not in (0, 1) for y in records.labels):
        raise ValueError("labels must be 0 or 1")
    counts: dict[tuple[int, ...], list[float]] = {}
    for x, y in zip(records.features, records.labels, strict=False):
        counts.setdefault(tuple(x), [0.0, 0.0])[y] += 1
    width = len(records.features[0])
    if epsilon is not None:
        if width > _MAX_NOISY_WIDTH:
            raise ValueError(f"a noisy histogram supports at most {_MAX_NOISY_WIDTH} features")
        # Noise goes on every possible cell, seen or not: noising only the
        # occupied cells would publish which feature vectors were in the data.
        rng = random.Random(seed)
        scale = 1.0 / epsilon
        for key in itertools.product((0, 1), repeat=width):
            cell = counts.setdefault(key, [0.0, 0.0])
            for y in (0, 1):
                noise = scale * (rng.expovariate(1.0) - rng.expovariate(1.0))
                cell[y] = max(0.0, cell[y] + noise)
    cells = tuple((key, (c[0], c[1])) for key, c in sorted(counts.items()))
    return HistogramModel(width, cells, smoothing, epsilon)


def model_confidence(model: HistogramModel, features: Sequence[int], label: int) -> float:
    """Return the model's confidence :math:`(c_y + s) / (c_0 + c_1 + 2s)` in ``label``.

    Parameters
    ----------
    model : HistogramModel
    features : sequence of int
        A feature vector of the model's width.
    label : int
        0 or 1.

    Returns
    -------
    float
        0.5 for a feature vector the model never saw.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> data = privacy.LabeledRecords(((0, 1), (0, 1)), (1, 1))
    >>> privacy.model_confidence(privacy.train_histogram(data), (0, 1), 1)
    0.75
    """
    if len(features) != model.width:
        raise ValueError("features must match the model's width")
    if label not in (0, 1):
        raise ValueError("label must be 0 or 1")
    counts = dict(model.cells).get(tuple(features), (0.0, 0.0))
    s = model.smoothing
    return (counts[label] + s) / (counts[0] + counts[1] + 2 * s)


def _scores(model: HistogramModel, records: LabeledRecords) -> tuple[float, ...]:
    return tuple(
        model_confidence(model, x, y)
        for x, y in zip(records.features, records.labels, strict=False)
    )


def _best_threshold(inside: Sequence[float], outside: Sequence[float]) -> float:
    candidates = sorted(set(inside) | set(outside))
    cuts = [(a + b) / 2 for a, b in zip(candidates, candidates[1:], strict=False)] or [
        candidates[0]
    ]

    def advantage(t: float) -> float:
        tpr = sum(s > t for s in inside) / len(inside)
        fpr = sum(s > t for s in outside) / len(outside)
        return tpr - fpr

    return max(cuts, key=advantage)


def membership_inference(
    model: HistogramModel,
    members: LabeledRecords,
    outsiders: LabeledRecords,
    *,
    shadows: int = 4,
    seed: int = DEFAULT_SEED,
) -> MembershipAttack:
    """Calibrate a confidence threshold on shadow models and attack ``model``.

    Each shadow is trained the same way as the target (same smoothing and
    privacy budget) on fresh synthetic records of the members' size; its own
    training records are the shadow members and a second fresh draw the
    shadow outsiders.

    Parameters
    ----------
    model : HistogramModel
        The target.
    members : LabeledRecords
        Records in the target's training set (the evaluation truth).
    outsiders : LabeledRecords
        Records not in it.
    shadows : int
        Number of shadow models, at least 1.
    seed : int

    Returns
    -------
    MembershipAttack

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> members = privacy.synthetic_records(60, seed=1)
    >>> outsiders = privacy.synthetic_records(60, seed=2)
    >>> model = privacy.train_histogram(members, smoothing=0.5)
    >>> privacy.membership_inference(model, members, outsiders).advantage > 0.3
    True
    """
    _validation.integer(shadows, "shadows", minimum=1)
    _validation.seed(seed)
    rng = random.Random(seed)
    size = len(members.features)
    inside: list[float] = []
    outside: list[float] = []
    for _ in range(shadows):
        shadow_in = synthetic_records(size, rng.randrange(2**32), features=model.width)
        shadow_out = synthetic_records(size, rng.randrange(2**32), features=model.width)
        shadow = train_histogram(
            shadow_in,
            smoothing=model.smoothing,
            epsilon=model.epsilon,
            seed=rng.randrange(2**32),
        )
        inside.extend(_scores(shadow, shadow_in))
        outside.extend(_scores(shadow, shadow_out))
    threshold = _best_threshold(inside, outside)
    member_scores = _scores(model, members)
    outsider_scores = _scores(model, outsiders)
    tpr = sum(s > threshold for s in member_scores) / len(member_scores)
    fpr = sum(s > threshold for s in outsider_scores) / len(outsider_scores)
    accuracy = (tpr * len(member_scores) + (1 - fpr) * len(outsider_scores)) / (
        len(member_scores) + len(outsider_scores)
    )
    return MembershipAttack(threshold, accuracy, tpr - fpr, member_scores, outsider_scores)
