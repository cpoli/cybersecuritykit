Data privacy: breakthroughs
===========================

.. include:: /_generated/nav/privacy.rst

.. epigraph::

   "Differential privacy describes a promise, made by a data holder, or
   curator, to a data subject: 'You will not be affected, adversely or
   otherwise, by allowing your data to be used in any study or analysis, no
   matter what other studies, data sets, or information sources, are
   available.'"
   -- Cynthia Dwork and Aaron Roth, *The Algorithmic Foundations of
   Differential Privacy*, 2014

Statistics are published so that people can learn about a population without
learning about any one member of it. For fifty years that goal kept being
missed in the same way: a release that looked harmless on its own was
combined with a few other answers, a voter roll or a handful of movie
ratings, and an individual fell out. In 1977 Tore Dalenius asked that a
statistical database reveal nothing about a person that could not be learned
without it. Dwork later proved that no useful release can meet that goal
when the attacker has auxiliary information, and differential privacy
replaced it with a promise about the *mechanism*: one person's data changes
the odds of any outcome by at most a factor :math:`e^{\varepsilon}`.
Dalenius's goal has no mechanism to simulate, so it is told here instead of
having an entry of its own.

This chronology traces the ideas behind :mod:`cybersecuritykit.privacy`,
from Warner's randomized-response survey of 1965 to the reconstruction of the
2010 US census. It alternates between attacks (trackers, reconstruction,
linkage, sparse-data and genomic re-identification, membership inference)
and the defences they provoked (syntactic anonymity in the form of
k-anonymity, l-diversity and t-closeness, then differential privacy and its
accounting tools). Each entry states the problem, gives the mechanism and its
key equation, and links the code and a gallery example that reproduce it.
Every person, rating, genotype and census block is synthetic and generated
from a seed, populations hold tens to thousands of records, and every
example runs in seconds. Two topics shared with blockchainkit, `anonymity
sets
<https://cpoli.github.io/blockchainkit/history/privacy_breakthroughs.html#k-anonymity-and-anonymity-sets-measuring-how-hidden-you-are>`__
and `Bloom filters
<https://cpoli.github.io/blockchainkit/history/structures_breakthroughs.html#bloom-filters-compact-approximate-membership>`__,
are taught there in full and only summarized here.

.. contents:: Timeline
   :local:
   :depth: 1

1965 -- Warner's randomized response
------------------------------------

Ask people directly whether they have broken a law and many will lie or
refuse. Stanley Warner, a statistician at the University of Waterloo, let
each respondent randomize the question in private. With probability
:math:`p` a spinner selects "are you in group A?", otherwise "are you *not*
in group A?", and the interviewer hears only the answer. If :math:`\lambda`
is the share of "yes" answers, the share :math:`\pi` of group A is still
estimated without bias,

.. math::

   \hat\pi = \frac{\lambda - (1 - p)}{2p - 1},
   \qquad
   \operatorname{Var}\hat\pi = \frac{\pi(1-\pi)}{n} + \frac{p(1-p)}{n(2p-1)^2},

and the second term is the price of deniability. In modern terms each answer
is :math:`\varepsilon`-differentially private with
:math:`\varepsilon = \ln(p / (1 - p))`, which makes Warner's design the
first *local* privacy mechanism, four decades before the definition.

*Implementation:* :func:`cybersecuritykit.privacy.systems.randomized_response.randomized_response`
runs the survey on seeded answers and returns the estimate, its standard
error and :math:`\varepsilon`;
:func:`cybersecuritykit.privacy.systems.randomized_response.warner_variance`
gives the variance above. The respondents are simulated and always follow
the protocol, so the evasive answers that motivated Warner do not appear.

*References:* S. L. Warner, "Randomized response: a survey technique for
eliminating evasive answer bias", *Journal of the American Statistical
Association* 60(309), 63–69 (1965).
`DOI <https://doi.org/10.1080/01621459.1965.10480775>`__.

.. minigallery:: ../../examples/privacy/surveys/plot_01_randomized_response.py

1979 -- The tracker defeats query-set-size control
--------------------------------------------------

Statistical databases of the 1970s answered only aggregate queries and
refused any query whose set :math:`C` was too small or too large, answering
only when :math:`k \le |C| \le n - k`. Dorothy Denning, Peter Denning and
Mayer Schwartz showed that this control is almost always useless. A *general
tracker* is any formula :math:`T` with :math:`2k \le |T| \le n - 2k`, and
with it every refused query is a combination of four permitted ones:

.. math::

   q(C) = q(C \lor T) + q(C \lor \lnot T) - q(T) - q(\lnot T).

Trackers are easy to find, almost every database has one, and the attacker
does not even need to know which records satisfy them. Restricting *which*
questions may be asked does not bound *what* their answers reveal together,
a lesson the reconstruction attacks below make quantitative.

*Implementation:* :func:`cybersecuritykit.privacy.systems.tracker.restricted_query`
answers counts and sums under the size control, and
:func:`cybersecuritykit.privacy.systems.tracker.tracker_attack` recovers a
refused answer from the four permitted ones. The database is a list of
synthetic people and the formulas are Python predicates rather than a query
language.

*References:* D. E. Denning, P. J. Denning and M. D. Schwartz, "The tracker:
a threat to statistical database security", *ACM Transactions on Database
Systems* 4(1), 76–96 (1979).
`DOI <https://doi.org/10.1145/320064.320069>`__.

.. minigallery:: ../../examples/privacy/queries/plot_02_tracker.py

1997 -- Linkage on ZIP code, sex and birth date
-----------------------------------------------

Massachusetts released the hospital records of state employees with names
removed. Latanya Sweeney bought the Cambridge voter roll for twenty dollars
and joined the two on the fields they shared, five-digit ZIP code, sex and
date of birth, and the governor's medical record came out by name. In 2000
she estimated from census data that 87% of the US population is unique on
that triple. The risk of a quasi-identifier :math:`Q` is the share of people
alone in their class,

.. math::

   u(Q) = \frac{|\{x : |\{y : Q(y) = Q(x)\}| = 1\}|}{n},

and every unique person who also appears on a named list is re-identified.
Fields that are not identifiers alone become one together.

*Implementation:* :func:`cybersecuritykit.privacy.systems.linkage.uniqueness`
measures :math:`u(Q)` and
:func:`cybersecuritykit.privacy.systems.linkage.linkage_attack` joins a
de-identified release to a named roll, scoring each link against the hidden
truth. Both tables come from
:func:`cybersecuritykit.privacy.systems.population.synthetic_population`:
invented names, a handful of ZIP codes in ``130xx`` and uniform birth dates,
so uniqueness is higher than in a real city.

*References:* L. Sweeney, "Weaving technology and policy together to
maintain confidentiality", *Journal of Law, Medicine & Ethics* 25(2–3),
98–110 (1997). `DOI <https://doi.org/10.1111/j.1748-720X.1997.tb01885.x>`__;
L. Sweeney, "Simple demographics often identify people uniquely", Carnegie
Mellon University, Data Privacy Working Paper 3 (2000).

.. minigallery:: ../../examples/privacy/reidentification/plot_10_sweeney_linkage.py

2002 -- k-anonymity by generalization and suppression
-----------------------------------------------------

Sweeney and Pierangela Samarati answered linkage with a guarantee. A release
is :math:`k`-anonymous if every combination of quasi-identifier values in it
is shared by at least :math:`k` records,

.. math::

   \min_{c \,\in\, \text{classes}} |c| \;\ge\; k,

so a linkage attack lands on a crowd of at least :math:`k` people. The table
gets there by *generalizing* each column up a hierarchy (``13053`` to
``1305*`` to ``130**``, an exact age to a band) and by *suppressing* a few
outlying records. Samarati searched the lattice of generalization levels for
the lowest node that works, so that nothing is generalized more than it must
be. The same crowd-counting idea measures hiding in mixers and ring
signatures, as `anonymity sets
<https://cpoli.github.io/blockchainkit/history/privacy_breakthroughs.html#k-anonymity-and-anonymity-sets-measuring-how-hidden-you-are>`__
in blockchainkit.

*Implementation:* :func:`cybersecuritykit.privacy.systems.anonymity.generalize`
applies a lattice node, :func:`cybersecuritykit.privacy.systems.anonymity.k_anonymity`
measures :math:`k`, and :func:`cybersecuritykit.privacy.systems.anonymity.k_anonymize`
walks the lattice bottom-up with an optional suppression budget. The lattice
has only three columns (ZIP, age, sex) and 60 nodes, so the search is
exhaustive rather than Samarati's binary search on height.

*References:* L. Sweeney, "k-anonymity: a model for protecting privacy",
*International Journal of Uncertainty, Fuzziness and Knowledge-Based Systems*
10(5), 557–570 (2002). `DOI <https://doi.org/10.1142/S0218488502001648>`__;
P. Samarati, "Protecting respondents' identities in microdata release",
*IEEE Transactions on Knowledge and Data Engineering* 13(6), 1010–1027
(2001). `DOI <https://doi.org/10.1109/69.971193>`__.

.. minigallery:: ../../examples/privacy/anonymization/plot_05_k_anonymity.py

2003 -- Dinur-Nissim reconstruction from noisy answers
------------------------------------------------------

A curator holds one secret bit per person, :math:`d \in \{0, 1\}^n`, and
answers subset-sum queries with bounded noise,
:math:`a_q = \sum_{i \in q} d_i + e_q` with :math:`|e_q| \le E`. Irit Dinur
and Kobbi Nissim proved that if every subset may be queried, any candidate
consistent with all the answers is close to the truth:

.. math::

   \Big|\sum_{i \in q} c_i - a_q\Big| \le E \ \ \forall q
   \quad\Longrightarrow\quad
   |\{i : c_i \ne d_i\}| \le 4E,

and with only :math:`O(n \log^2 n)` random queries a linear program achieves
the same with noise up to :math:`o(\sqrt n)`. Too many accurate answers
destroy privacy, whatever restrictions are placed on the questions. This
*Fundamental Law of Information Recovery* is why differential privacy adds
noise that grows with the number of queries.

*Implementation:* :func:`cybersecuritykit.privacy.systems.reconstruction.noisy_subset_sums`
publishes the noisy answers and
:func:`cybersecuritykit.privacy.systems.reconstruction.reconstruction_attack`
returns the first consistent candidate in a brute-force search over all
:math:`2^n` databases. With :math:`n = 12` the exponential search stands in
for the paper's linear program.

*References:* I. Dinur and K. Nissim, "Revealing information while
preserving privacy", *Proceedings of the 22nd ACM Symposium on Principles of
Database Systems (PODS)*, 202–210 (2003).
`DOI <https://doi.org/10.1145/773153.773173>`__.

.. minigallery:: ../../examples/privacy/queries/plot_03_dinur_nissim.py

2006 -- The Laplace mechanism and differential privacy
------------------------------------------------------

Cynthia Dwork, Frank McSherry, Kobbi Nissim and Adam Smith defined privacy as
a property of the algorithm instead of the data. A randomized mechanism
:math:`M` is :math:`\varepsilon`-differentially private if, for any two
databases :math:`D, D'` that differ in one person and any set of outputs
:math:`S`,

.. math::

   \Pr[M(D) \in S] \;\le\; e^{\varepsilon} \Pr[M(D') \in S].

Whatever the attacker already knows, one person's presence shifts the odds
of any conclusion by at most :math:`e^{\varepsilon}`. A query :math:`f` with
sensitivity :math:`\Delta f`, the most one person can move it, is released
privately by adding Laplace noise of scale :math:`\Delta f / \varepsilon`.
The guarantee survives post-processing and composes, which syntactic
definitions such as k-anonymity do not.

*Implementation:* :func:`cybersecuritykit.privacy.systems.mechanisms.laplace_mechanism`
draws releases of one value and
:func:`cybersecuritykit.privacy.systems.mechanisms.laplace_density` gives the
density used to check the :math:`e^{\pm\varepsilon}` ratio pointwise. Noise
comes from a seeded ``random.Random`` in double precision; real deployments
must also defend against floating-point attacks on the noise, which this
version ignores.

*References:* C. Dwork, F. McSherry, K. Nissim and A. Smith, "Calibrating
noise to sensitivity in private data analysis", *Theory of Cryptography
Conference (TCC)*, LNCS 3876, 265–284 (2006).
`DOI <https://doi.org/10.1007/11681878_14>`__.

.. minigallery:: ../../examples/privacy/differential/plot_20_laplace_mechanism.py

2006 -- l-diversity against the homogeneity attack
--------------------------------------------------

k-anonymity hides who a record belongs to, but not what it says. Ashwin
Machanavajjhala, Johannes Gehrke, Daniel Kifer and Muthuramakrishnan
Venkitasubramaniam described two leaks. In the *homogeneity attack* every
record in the target's class has the same sensitive value; in the
*background-knowledge attack* the attacker rules some values out and the rest
of the class is homogeneous. They asked each class to hold at least :math:`l`
well-represented values, in the strongest simple form through its entropy:

.. math::

   -\sum_{s} p(c, s) \ln p(c, s) \;\ge\; \ln l
   \quad \text{for every class } c.

The weaker distinct-value form is easy to meet with a class dominated by one
value, which is the skewness weakness the next entry addresses.

*Implementation:* :func:`cybersecuritykit.privacy.systems.anonymity.l_diversity`
and :func:`cybersecuritykit.privacy.systems.anonymity.entropy_l_diversity`
measure the release, :func:`cybersecuritykit.privacy.systems.anonymity.k_anonymize`
accepts an ``l`` requirement, and
:func:`cybersecuritykit.privacy.systems.anonymity.homogeneity_attack` plays the
attacker, with ``exclude`` as background knowledge. The search enforces
distinct :math:`l`-diversity only; the entropy and recursive variants are
measured, not enforced.

*References:* A. Machanavajjhala, J. Gehrke, D. Kifer and M.
Venkitasubramaniam, "l-diversity: privacy beyond k-anonymity", *22nd
International Conference on Data Engineering (ICDE)*, 24 (2006).
`DOI <https://doi.org/10.1109/ICDE.2006.1>`__.

.. minigallery:: ../../examples/privacy/anonymization/plot_06_l_diversity.py

2007 -- t-closeness and the similarity attack
---------------------------------------------

l-diversity counts values but ignores their meaning and their frequencies. A
class whose diagnoses are all heart conditions reveals a heart condition, and
a class that is half HIV-positive in a population where 1% are reveals a
great deal, though both are diverse. Ninghui Li, Tiancheng Li and Suresh
Venkatasubramanian asked that each class look like the whole table: the
distance between a class's distribution :math:`P_c` and the table's
:math:`Q` must be at most :math:`t`. For an ordered attribute they used the
Earth Mover's Distance,

.. math::

   D[P, Q] = \frac{1}{m - 1} \sum_{i=1}^{m}
   \Bigl| \sum_{j=1}^{i} (p_j - q_j) \Bigr|,

which charges more for moving mass far along the order. The cost is utility:
as :math:`t` shrinks, each class says less than the population average.

*Implementation:* :func:`cybersecuritykit.privacy.systems.anonymity.t_closeness`
computes the largest distance from a class to the table, ordered or
unordered (total variation), and
:func:`cybersecuritykit.privacy.systems.anonymity.k_anonymize` accepts a
``t`` bound with an ``order`` of the diagnoses. The ground order of six
diagnoses is chosen by hand, where the paper derives distances from a
hierarchy.

*References:* N. Li, T. Li and S. Venkatasubramanian, "t-closeness: privacy
beyond k-anonymity and l-diversity", *23rd International Conference on Data
Engineering (ICDE)*, 106–115 (2007).
`DOI <https://doi.org/10.1109/ICDE.2007.367856>`__.

.. minigallery:: ../../examples/privacy/anonymization/plot_07_t_closeness.py

2007 -- The exponential mechanism
---------------------------------

Adding noise works for numbers, but many answers are not numbers: the most
common diagnosis, the best price, the winning model. Frank McSherry and
Kunal Talwar scored each candidate :math:`r` with a utility
:math:`u(D, r)` of sensitivity :math:`\Delta u` and chose :math:`r` with
probability

.. math::

   \Pr[r] \;\propto\; \exp\!\Bigl(\frac{\varepsilon\, u(D, r)}{2 \Delta u}\Bigr).

The result is :math:`\varepsilon`-differentially private and, with high
probability, picks a candidate whose utility is within
:math:`O(\Delta u \ln |R| / \varepsilon)` of the best. Every private
selection algorithm since, from private medians to private model selection,
can be read as an instance of it.

*Implementation:* :func:`cybersecuritykit.privacy.systems.mechanisms.exponential_mechanism`
computes the probabilities for a finite candidate list and samples from
them. The candidates are listed explicitly, so the continuous ranges of the
paper's pricing application are left out.

*References:* F. McSherry and K. Talwar, "Mechanism design via differential
privacy", *48th IEEE Symposium on Foundations of Computer Science (FOCS)*,
94–103 (2007). `DOI <https://doi.org/10.1109/FOCS.2007.66>`__.

.. minigallery:: ../../examples/privacy/differential/plot_21_exponential_mechanism.py

2008 -- De-anonymizing the Netflix Prize data
---------------------------------------------

In 2006 Netflix released 100 million movie ratings with subscriber names
replaced by numbers. Arvind Narayanan and Vitaly Shmatikov showed that a few
ratings known approximately, with their dates, single out one record, and
matched some to public IMDb reviews. Their *Scoreboard-RH* scores every
record :math:`r` against the auxiliary information,

.. math::

   S(\mathrm{aux}, r) = \sum_{i \in \mathrm{aux}} \frac{\mathrm{sim}(\mathrm{aux}_i, r_i)}
   {\log(1 + |\mathrm{supp}(i)|)},

so that rare movies count most, and declares a match only when the best
score stands :math:`\phi` standard deviations above the second best. In
sparse, high-dimensional data almost nobody has a crowd to hide in, so
k-anonymity cannot be reached without destroying the data.

*Implementation:* :func:`cybersecuritykit.privacy.systems.sparse.synthetic_ratings`
generates a long-tailed ratings table,
:func:`cybersecuritykit.privacy.systems.sparse.auxiliary_information` draws
noisy known ratings, and
:func:`cybersecuritykit.privacy.systems.sparse.sparse_deanonymize` runs the
scoreboard with the eccentricity test. The dataset has hundreds of users and
items rather than half a million and 17,770, and similarity is a simple
tolerance on stars and days.

*References:* A. Narayanan and V. Shmatikov, "Robust de-anonymization of
large sparse datasets", *IEEE Symposium on Security and Privacy*, 111–125
(2008). `DOI <https://doi.org/10.1109/SP.2008.33>`__.

.. minigallery:: ../../examples/privacy/reidentification/plot_11_netflix_deanonymization.py

2008 -- Detecting a person in a pooled DNA mixture
--------------------------------------------------

Genome-wide association studies published the allele frequencies of their
case pools, on the grounds that an average over hundreds of people reveals
nobody. Nils Homer and colleagues showed that, given someone's genotype
:math:`Y_j` at thousands of SNPs and a reference population's frequencies
:math:`Pop_j`, the pool frequencies :math:`M_j` lean slightly towards each
member, and the lean adds up:

.. math::

   D_j = |Y_j - Pop_j| - |Y_j - M_j|,
   \qquad
   T = \frac{\bar D}{s_D / \sqrt{n}}.

Outsiders give :math:`T` near zero and members give large :math:`T`. Within
weeks the NIH and the Wellcome Trust withdrew public access to pooled GWAS
statistics. Aggregates over many people protect nobody when there are many
more aggregates than people.

*Implementation:* :func:`cybersecuritykit.privacy.systems.genomic.population_frequencies`,
:func:`cybersecuritykit.privacy.systems.genomic.sample_genotypes` and
:func:`cybersecuritykit.privacy.systems.genomic.pool_frequencies` build a
synthetic study, and :func:`cybersecuritykit.privacy.systems.genomic.homer_test`
computes :math:`T`. SNPs are independent and genotypes are allele fractions
0, 0.5 or 1 drawn from known frequencies, so linkage disequilibrium and
population structure, which complicate the real test, are absent.

*References:* N. Homer et al., "Resolving individuals contributing trace
amounts of DNA to highly complex mixtures using high-density SNP genotyping
microarrays", *PLoS Genetics* 4(8), e1000167 (2008).
`DOI <https://doi.org/10.1371/journal.pgen.1000167>`__.

.. minigallery:: ../../examples/privacy/reidentification/plot_12_homer_genomic_mixture.py

2010 -- Advanced composition
----------------------------

Every private answer spends budget, and the simple bound adds up: :math:`k`
mechanisms at :math:`\varepsilon` each are :math:`k\varepsilon`-private, so a
thousand small queries seem to leave no privacy. Cynthia Dwork, Guy Rothblum
and Salil Vadhan treated the privacy loss
:math:`\ln \frac{p(x \mid D)}{p(x \mid D')}` as a random variable whose mean
per step is only about :math:`\varepsilon^2/2`. Its sum concentrates, so for
any :math:`\delta' > 0` the composition is
:math:`(\varepsilon', k\delta + \delta')`-private with

.. math::

   \varepsilon' = \sqrt{2k \ln(1/\delta')}\,\varepsilon
   + k\varepsilon\,(e^{\varepsilon} - 1).

The budget grows like :math:`\sqrt k` instead of :math:`k`, which is what
makes long interactive analyses, and later private training, affordable.

*Implementation:* :func:`cybersecuritykit.privacy.systems.composition.basic_composition`
and :func:`cybersecuritykit.privacy.systems.composition.advanced_composition`
give the two bounds, and
:func:`cybersecuritykit.privacy.systems.composition.privacy_loss_samples`
simulates the summed loss of Laplace releases against the worst pair of
neighbours. Only the non-adaptive, homogeneous case is computed; the paper's
theorem also covers adaptively chosen mechanisms.

*References:* C. Dwork, G. N. Rothblum and S. Vadhan, "Boosting and
differential privacy", *51st IEEE Symposium on Foundations of Computer
Science (FOCS)*, 51–60 (2010).
`DOI <https://doi.org/10.1109/FOCS.2010.12>`__.

.. minigallery:: ../../examples/privacy/differential/plot_22_advanced_composition.py

2014 -- RAPPOR: local differential privacy at scale
---------------------------------------------------

Central differential privacy trusts a curator with the raw data. Úlfar
Erlingsson, Vasyl Pihur and Aleksandra Korolova built RAPPOR for Chrome so
that each browser randomizes its own report before sending it, in the spirit
of Warner. A client hashes its value into a Bloom filter :math:`B`, keeps a
*permanent* randomized copy whose bits are forced to 1 or 0 with probability
:math:`f/2` each, and sends *instantaneous* reports drawn from that copy with
probabilities :math:`q` and :math:`p`. The permanent step bounds what any
number of reports reveals,

.. math::

   \varepsilon_\infty = 2h \ln\!\Bigl(\frac{1 - f/2}{f/2}\Bigr),

for :math:`h` hash functions. The server inverts the noise on the bit counts
and regresses them on the candidates' Bloom filters. The filter itself is
taught in blockchainkit's `Bloom filters
<https://cpoli.github.io/blockchainkit/history/structures_breakthroughs.html#bloom-filters-compact-approximate-membership>`__
entry.

*Implementation:* :func:`cybersecuritykit.privacy.systems.rappor.bloom_filter`,
:func:`cybersecuritykit.privacy.systems.rappor.rappor_encode` and
:func:`cybersecuritykit.privacy.systems.rappor.rappor_decode` implement the
client and the server. Each client sends one report, there is a single
cohort, and decoding uses ordinary least squares over a known candidate
list, where the deployed system uses many cohorts, lasso selection and
significance tests.

*References:* Ú. Erlingsson, V. Pihur and A. Korolova, "RAPPOR: randomized
aggregatable privacy-preserving ordinal response", *ACM Conference on
Computer and Communications Security (CCS)*, 1054–1067 (2014).
`DOI <https://doi.org/10.1145/2660267.2660348>`__.

.. minigallery:: ../../examples/privacy/differential/plot_24_rappor.py

2016 -- DP-SGD and the moments accountant
-----------------------------------------

Martín Abadi, Andy Chu, Ian Goodfellow, Brendan McMahan, Ilya Mironov, Kunal
Talwar and Li Zhang built differential privacy into the training loop of
deep learning. Each step samples a batch with probability :math:`q` per
example, clips every example's gradient to norm :math:`C` and adds Gaussian
noise before averaging,

.. math::

   \tilde g = \frac{1}{|B|}\Bigl(\sum_{i \in B} \frac{g_i}{\max(1, \|g_i\| / C)}
   + \mathcal N(0, \sigma^2 C^2 I)\Bigr).

Their *moments accountant* tracks the log moments of the privacy loss of the
subsampled Gaussian and composes them over steps. For :math:`q = 0.01`,
:math:`\sigma = 4` and 10,000 steps it gives :math:`\varepsilon \approx 1.26`
at :math:`\delta = 10^{-5}`, where the strong composition theorem gives
9.34. DP-SGD is still the standard way to train private models.

*Implementation:* :func:`cybersecuritykit.privacy.systems.dpsgd.dp_sgd` trains
a two-feature logistic regression on
:func:`cybersecuritykit.privacy.systems.dpsgd.synthetic_classification`, and
:func:`cybersecuritykit.privacy.systems.dpsgd.moments_accountant` with
:func:`cybersecuritykit.privacy.systems.dpsgd.sampled_gaussian_rdp` computes
:math:`\varepsilon` at integer orders. The model is linear, not a deep
network, and the accountant uses the exact binomial expansion at integer
orders instead of the paper's numerical integration.

*References:* M. Abadi et al., "Deep learning with differential privacy",
*ACM Conference on Computer and Communications Security (CCS)*, 308–318
(2016). `DOI <https://doi.org/10.1145/2976749.2978318>`__.

.. minigallery:: ../../examples/privacy/differential/plot_25_dp_sgd.py

2017 -- Membership inference with shadow models
-----------------------------------------------

A trained model summarizes its training set, and a model that memorizes is
more confident on records it saw. Reza Shokri, Marco Stronati, Congzheng
Song and Vitaly Shmatikov turned that into an attack with query access only.
The attacker trains *shadow models* on data from the same distribution,
where it knows who was in and who was out, learns how a member's confidence
looks, and applies the rule to the target:

.. math::

   \text{member}(x, y) \iff \Pr_{\text{model}}[y \mid x] > \tau,
   \qquad
   \text{advantage} = \Pr[\text{TP}] - \Pr[\text{FP}].

Membership is the most basic thing a private model must hide: differential
privacy bounds the advantage by :math:`e^{\varepsilon} - 1`, and membership
inference has become the standard empirical test of that promise.

*Implementation:* :func:`cybersecuritykit.privacy.systems.membership.train_histogram`
trains a lookup-table model, optionally with Laplace noise on its counts,
:func:`cybersecuritykit.privacy.systems.membership.model_confidence` queries
it, and :func:`cybersecuritykit.privacy.systems.membership.membership_inference`
calibrates a threshold on shadow models trained on
:func:`cybersecuritykit.privacy.systems.membership.synthetic_records`. The
target is an extreme memorizer over eight binary features and the attack
model is a single threshold, where the paper attacks neural networks with a
learned classifier.

*References:* R. Shokri, M. Stronati, C. Song and V. Shmatikov, "Membership
inference attacks against machine learning models", *IEEE Symposium on
Security and Privacy*, 3–18 (2017).
`DOI <https://doi.org/10.1109/SP.2017.41>`__.

.. minigallery:: ../../examples/privacy/reidentification/plot_13_membership_inference.py

2017 -- Rényi differential privacy
----------------------------------

Advanced composition applies a worst-case bound once. Ilya Mironov tracked
the whole distribution of the privacy loss through the Rényi divergence of
order :math:`\alpha > 1`. A mechanism is :math:`(\alpha, \rho)`-RDP if
:math:`D_\alpha(M(D) \,\|\, M(D')) \le \rho` for all neighbours. RDP
composes by plain addition at every order, and converts back at the end:

.. math::

   \varepsilon = k\rho(\alpha) + \frac{\ln(1/\delta)}{\alpha - 1},

minimized over :math:`\alpha`. For the Gaussian mechanism with noise
:math:`\sigma` the curve is :math:`\rho(\alpha) = \alpha / (2\sigma^2)`.
RDP made the moments accountant a general tool, and it is the accountant in
today's private-training libraries.

*Implementation:* :func:`cybersecuritykit.privacy.systems.renyi.gaussian_rdp`
and :func:`cybersecuritykit.privacy.systems.renyi.laplace_rdp` give the
curves, :func:`cybersecuritykit.privacy.systems.renyi.rdp_to_dp` converts one
order, and :func:`cybersecuritykit.privacy.systems.renyi.rdp_account`
composes and picks the best order from a fixed grid. The conversion is
Mironov's original one; later, slightly tighter conversions are left out.

*References:* I. Mironov, "Rényi differential privacy", *30th IEEE Computer
Security Foundations Symposium (CSF)*, 263–275 (2017).
`DOI <https://doi.org/10.1109/CSF.2017.11>`__.

.. minigallery:: ../../examples/privacy/differential/plot_23_renyi_dp.py

2018 -- Census block reconstruction
-----------------------------------

A census publishes only aggregates, but many of them: for every block, the
count, median age and mean age of everyone, of each sex, of each race and of
each sex-race pair. Simson Garfinkel, John Abowd and Christian Martindale
showed that those tables act as equations. Each published statistic
constrains the unknown ages :math:`x_1 \le \dots \le x_c` of a group,

.. math::

   \sum_{j=1}^{c} x_j = c\,\bar x,
   \qquad
   \tfrac12\left(x_{\lceil c/2 \rceil} + x_{\lfloor c/2 \rfloor + 1}\right) = m,

and a solver finds every population consistent with all of them. Re-running
its 2010 tabulations this way, the US Census Bureau recovered the exact
records of 46% of the population, and it protected the 2020 census with a
differentially private disclosure-avoidance system. Dinur and Nissim's law,
fifteen years on, at national scale.

*Implementation:* :func:`cybersecuritykit.privacy.systems.census.census_tables`
publishes the statistics of one synthetic block and
:func:`cybersecuritykit.privacy.systems.census.census_reconstruct` enumerates
every consistent block with pruning. The block has a handful of residents,
two sexes and two races, and an exhaustive search replaces the SAT solver.

*References:* S. Garfinkel, J. M. Abowd and C. Martindale, "Understanding
database reconstruction attacks on public data", *ACM Queue* 16(5) (2018),
reprinted in *Communications of the ACM* 62(3), 46–53 (2019).
`DOI <https://doi.org/10.1145/3287287>`__.

.. minigallery:: ../../examples/privacy/queries/plot_04_census_reconstruction.py
