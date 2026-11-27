r"""Detecting an individual in a pooled genomic mixture (Homer et al., 2008).

N. Homer, S. Szelinger, M. Redman, D. Duggan, W. Tembe, J. Muehling,
J. V. Pearson, D. A. Stephan, S. F. Nelson and D. W. Craig, "Resolving
individuals contributing trace amounts of DNA to highly complex mixtures
using high-density SNP genotyping microarrays", *PLoS Genetics* 4(8) (2008),
e1000167. Genome-wide association studies published only *aggregate* allele
frequencies, which seemed safe. Homer et al. showed that, given a person's
genotype and a reference population, the aggregate reveals whether that person
was in the study; the NIH withdrew public access to pooled GWAS data within
weeks. For each SNP ``j`` with the person's allele fraction :math:`Y_j`,
mixture frequency :math:`M_j` and reference frequency :math:`Pop_j`,

.. math:: D_j = |Y_j - Pop_j| - |Y_j - M_j|, \qquad
          T = \frac{\bar D}{s_D / \sqrt{n}},

and a large :math:`T` means the person pulls the mixture towards themself.

The genotypes here are synthetic: independent SNPs with uniform allele
frequencies and Hardy-Weinberg genotypes, encoded as allele fractions
0, 1/2 and 1.
"""

import math
import random
from collections.abc import Sequence

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.privacy.core.base import HomerTest

__all__ = ["homer_test", "pool_frequencies", "population_frequencies", "sample_genotypes"]


def population_frequencies(snps: int, seed: int = DEFAULT_SEED) -> tuple[float, ...]:
    """Draw a population's allele frequencies, uniform on [0.05, 0.95].

    Parameters
    ----------
    snps : int
        Number of SNPs, at least 2.
    seed : int

    Returns
    -------
    tuple of float

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> len(privacy.population_frequencies(100, seed=1))
    100
    """
    _validation.integer(snps, "snps", minimum=2)
    _validation.seed(seed)
    rng = random.Random(seed)
    return tuple(rng.uniform(0.05, 0.95) for _ in range(snps))


def sample_genotypes(
    frequencies: Sequence[float], individuals: int, seed: int = DEFAULT_SEED
) -> tuple[tuple[float, ...], ...]:
    """Sample individuals' genotypes as allele fractions 0, 0.5 or 1.

    Parameters
    ----------
    frequencies : sequence of float
        Allele frequency of each SNP, each in [0, 1].
    individuals : int
        At least 1.
    seed : int

    Returns
    -------
    tuple of tuple of float
        One genotype per individual.

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.sample_genotypes((0.0, 1.0), 2, seed=1)
    ((0.0, 1.0), (0.0, 1.0))
    """
    _validation.integer(individuals, "individuals", minimum=1)
    _validation.seed(seed)
    for f in frequencies:
        _validation.probability(f, "frequency")
    rng = random.Random(seed)
    return tuple(
        tuple(((rng.random() < f) + (rng.random() < f)) / 2 for f in frequencies)
        for _ in range(individuals)
    )


def pool_frequencies(genotypes: Sequence[Sequence[float]]) -> tuple[float, ...]:
    """Average genotypes into the published per-SNP allele frequencies.

    Parameters
    ----------
    genotypes : sequence of sequence of float
        At least one genotype.

    Returns
    -------
    tuple of float

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> privacy.pool_frequencies(((0.0, 1.0), (0.5, 1.0)))
    (0.25, 1.0)
    """
    if not genotypes:
        raise ValueError("genotypes must not be empty")
    return tuple(sum(column) / len(genotypes) for column in zip(*genotypes, strict=False))


def homer_test(
    genotype: Sequence[float],
    mixture: Sequence[float],
    reference: Sequence[float],
    *,
    threshold: float = 3.0,
) -> HomerTest:
    """Test whether ``genotype`` contributed to the pooled ``mixture``.

    Parameters
    ----------
    genotype : sequence of float
        The person's allele fractions.
    mixture : sequence of float
        Published frequencies of the study pool.
    reference : sequence of float
        Frequencies of a reference population.
    threshold : float
        :math:`T` above which the person is declared in the pool.

    Returns
    -------
    HomerTest

    Examples
    --------
    >>> from cybersecuritykit import privacy
    >>> round(privacy.homer_test((1.0, 0.0, 0.5), (0.8, 0.1, 0.5), (0.5, 0.5, 0.4)).t_statistic, 3)
    3.024
    """
    if not len(genotype) == len(mixture) == len(reference):
        raise ValueError("genotype, mixture and reference must have the same length")
    if len(genotype) < 2:
        raise ValueError("the test needs at least two SNPs")
    distances = tuple(
        abs(y - pop) - abs(y - m) for y, m, pop in zip(genotype, mixture, reference, strict=False)
    )
    n = len(distances)
    mean = sum(distances) / n
    sd = math.sqrt(sum((d - mean) ** 2 for d in distances) / (n - 1))
    t = mean / (sd / math.sqrt(n)) if sd > 0 else 0.0
    return HomerTest(distances, mean, t, threshold, t > threshold)
