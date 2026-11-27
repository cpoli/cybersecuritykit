Exercises: cybersecuritykit.privacy
===================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work. The problems
follow the order of :doc:`the history page </history/privacy_breakthroughs>`.

1. Warner: when deniability costs as much as sampling
-----------------------------------------------------

From :doc:`/api/gallery/privacy/surveys/plot_01_randomized_response`. For
:math:`\pi = 0.25` and :math:`n = 2000`, find the :math:`p` at which the
deniability term of the variance equals the sampling term, and give the
:math:`\varepsilon` of that design.

.. dropdown:: Solution

   .. doctest::

      >>> import math
      >>> x = 0.25 * 0.75 / (1 + 4 * 0.25 * 0.75)
      >>> p = (1 + math.sqrt(1 - 4 * x)) / 2
      >>> round(p, 4), round(math.log(p / (1 - p)), 3)
      (0.878, 1.973)
      >>> sampling = 0.25 * 0.75 / 2000
      >>> abs(csk.privacy.warner_variance(0.25, p, 2000) - 2 * sampling) < 1e-12
      True

   Setting :math:`p(1-p)/(2p-1)^2 = \pi(1-\pi)` and writing
   :math:`x = p(1-p)`, so that :math:`(2p-1)^2 = 1 - 4x`, gives
   :math:`x = \pi(1-\pi) / (1 + 4\pi(1-\pi))`. The design is
   :math:`p \approx 0.878`, a spinner weighted about seven to one, with
   :math:`\varepsilon \approx 1.97`. Any :math:`p` closer to :math:`1/2`
   buys more deniability, but then the randomization, not the sample,
   dominates the error. The balance point does not depend on :math:`n`,
   since both terms scale as :math:`1/n`.

2. The tracker: how large a size control can be beaten
------------------------------------------------------

From :doc:`/api/gallery/privacy/queries/plot_02_tracker`. The database raises
:math:`k` to 15. Is "is female" still a general tracker for these 40 people?
Find the largest :math:`k` for which some tracker of the form "age below
:math:`a`" exists.

.. dropdown:: Solution

   .. doctest::

      >>> people = csk.privacy.synthetic_population(40, seed=1979)
      >>> women = sum(p.sex == "F" for p in people)
      >>> women, 2 * 15 <= women <= 40 - 2 * 15
      (27, False)
      >>> def largest_k(a):
      ...     size = sum(p.age < a for p in people)
      ...     return min(size, 40 - size) // 2
      >>> max(largest_k(a) for a in range(120))
      10
      >>> [a for a in range(120) if largest_k(a) == 10]
      [44, 45, 46]

   No. A general tracker needs :math:`2k \le |T| \le n - 2k`, and with
   :math:`k = 15` and :math:`n = 40` that asks for
   :math:`30 \le |T| \le 10`, which no formula meets. The largest workable
   size control is :math:`k = 10`, met only by a tracker that splits the
   table exactly in half, such as "age below 44". At that point the database
   already refuses every query on fewer than a quarter of its records, so
   the control blocks useful statistics long before it stops trackers.

3. Sweeney: linking on the birth year
-------------------------------------

From :doc:`/api/gallery/privacy/reidentification/plot_10_sweeney_linkage`.
Replace the birth date by the birth year (the ``age`` field). How many
records can the attacker still link correctly, and why do some links now
name the wrong person?

.. dropdown:: Solution

   .. doctest::

      >>> people = csk.privacy.synthetic_population(1000, seed=1997)
      >>> voters = people[::2]
      >>> full = csk.privacy.linkage_attack(people, voters)
      >>> full.linked, full.correct
      (502, 500)
      >>> year = csk.privacy.linkage_attack(people, voters, ["zip_code", "sex", "age"])
      >>> year.linked, year.correct
      (391, 247)

   With the full birth date, 500 of the 502 links are right. With the birth
   year, 247 records are still re-identified, about half of the voters, but
   144 of the 391 links are wrong. A link is made whenever exactly one
   *voter* matches the released triple. The roll lists only half the town,
   so a released record can have one matching voter while its real owner,
   who shares the same ZIP code, sex and age, is not on the roll. A coarser
   quasi-identifier makes those collisions common. That is no comfort to the
   people who are linked, and the wrong links are themselves a harm: the
   attacker cannot tell which links are right.

4. k-anonymity: the price of 5-year age bands
---------------------------------------------

From :doc:`/api/gallery/privacy/anonymization/plot_05_k_anonymity`. Count, for
:math:`k = 2`, how many records the release must suppress to keep exact ZIP
codes and 5-year age bands, levels ``(0, 1, 0)``.

.. dropdown:: Solution

   .. doctest::

      >>> people = csk.privacy.synthetic_population(200, seed=2002)
      >>> table = csk.privacy.generalize(people, (0, 1, 0))
      >>> classes = csk.privacy.equivalence_classes(table)
      >>> sum(len(c.conditions) for c in classes if len(c.conditions) < 2)
      54
      >>> csk.privacy.k_anonymize(people, 2, max_suppressed=54).levels
      (0, 1, 0)

   Every record alone in its class must go: 54 of the 200, more than a
   quarter of the clinic. With a budget of 54 suppressions the search stops
   at exactly those levels. The example's budget of 20 keeps the 5-year
   bands only by also dropping sex, levels ``(0, 1, 1)``. That is the usual
   trade: each column can be kept more precise only by dropping more of the
   people who make it unusual, and those are often the records an analyst
   most wants.

5. Dinur-Nissim: how much noise a few queries tolerate
------------------------------------------------------

From :doc:`/api/gallery/privacy/queries/plot_03_dinur_nissim`. Repeat the
attack with ``count=200`` random queries instead of all :math:`2^{12}`. How
large can :math:`E` be before the candidate is no better than a coin flip
per person?

.. dropdown:: Solution

   .. doctest::

      >>> secret = (1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0)
      >>> def errors(e):
      ...     return csk.privacy.reconstruction_attack(secret, e, count=200, seed=2003).errors
      >>> [errors(e) for e in range(12)]
      [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
      >>> next(e for e in range(100) if errors(e) >= 6)
      24

   Two hundred random queries reconstruct all twelve bits exactly for every
   :math:`E` up to 11, and the first noise level that gets half the bits
   wrong is :math:`E = 24`, twice the size of the database. The reason is
   that the noise is uniform on :math:`[-E, E]`: with 200 draws some answers
   land on the edges, and an answer exactly :math:`E` above the truth tells
   the attacker that the true sum is at least :math:`a - E`. Bounded noise
   leaks through its bounds. This is one reason differential privacy uses
   unbounded noise such as the Laplace distribution, whose tails carry no
   such hard edge.

6. Laplace: the sensitivity of a mean
-------------------------------------

From :doc:`/api/gallery/privacy/differential/plot_20_laplace_mechanism`. A
query asks for the average age of the 200 patients, with ages clipped to
:math:`[0, 100]`. What is its sensitivity, and what noise scale does
:math:`\varepsilon = 0.5` need? Compare the expected absolute error with the
count above.

.. dropdown:: Solution

   .. doctest::

      >>> sensitivity = 100 / 200
      >>> mean_release = csk.privacy.laplace_mechanism(45.0, sensitivity, 0.5, seed=1)
      >>> count_release = csk.privacy.laplace_mechanism(42.0, 1.0, 0.5, seed=1)
      >>> sensitivity, mean_release.scale, count_release.scale
      (0.5, 1.0, 2.0)

   With the number of patients public, changing one patient's age moves the
   sum by at most 100 and the mean by at most :math:`100 / 200 = 0.5`. The
   scale is :math:`\Delta f / \varepsilon = 1`, and since the expected
   absolute value of a Laplace variable is its scale, the mean is off by 1
   year on average against 2 patients for the count. Relative to the
   answers, the mean is far more accurate: averages over many people have
   small sensitivity. Clipping is what makes the sensitivity finite. Without
   a bound on ages, one patient could move the mean arbitrarily far.

7. l-diversity: a 3-diverse release
-----------------------------------

From :doc:`/api/gallery/privacy/anonymization/plot_06_l_diversity`. Find the
minimal 3-anonymous release that is 3-diverse. What are its levels and its
entropy :math:`l`, and is it entropy 2-diverse?

.. dropdown:: Solution

   .. doctest::

      >>> season = ("flu",) * 5 + ("asthma", "heart disease", "hypertension")
      >>> people = csk.privacy.synthetic_population(60, seed=2001, conditions=season)
      >>> table = csk.privacy.k_anonymize(people, 3, l=3)
      >>> table.levels, csk.privacy.l_diversity(table)
      ((1, 4, 1), 3)
      >>> round(csk.privacy.entropy_l_diversity(table), 3)
      1.763

   The search has to suppress the ages entirely, merge the sexes and cut the
   ZIP code to four digits, levels ``(1, 4, 1)``, before every class holds
   three distinct diagnoses. Even then the entropy :math:`l` is only 1.76:
   in the worst class flu is so common that the mix carries less
   uncertainty than two equally likely values would. The release is
   distinct 3-diverse but not entropy 2-diverse, and an attacker who guesses
   "flu" for everyone in that class is usually right. Distinct values say
   nothing about how often each occurs.

8. t-closeness: ordered and unordered distances
-----------------------------------------------

From :doc:`/api/gallery/privacy/anonymization/plot_07_t_closeness`. Repeat
the search with the unordered distance (``order=None``) and :math:`t = 0.2`.
Which levels does it return, and why does the unordered distance demand more
generalization than the ordered one?

.. dropdown:: Solution

   .. doctest::

      >>> people = csk.privacy.synthetic_population(120, seed=2007)
      >>> order = csk.privacy.CONDITIONS
      >>> csk.privacy.k_anonymize(people, 4, l=3, t=0.2, order=order).levels
      (0, 4, 1)
      >>> table = csk.privacy.k_anonymize(people, 4, l=3, t=0.2)
      >>> table.levels
      (2, 4, 1)
      >>> round(csk.privacy.t_closeness(table), 3), round(csk.privacy.t_closeness(table, order), 3)
      (0.101, 0.032)

   The unordered search returns ``(2, 4, 1)``, two ZIP digits coarser than
   the ordered search's ``(0, 4, 1)``. With no order, the distance is total
   variation: every unit of probability in the wrong diagnosis costs the
   same. The ordered Earth Mover's Distance divides by :math:`m - 1` and
   charges little for moving mass between neighbours such as heart disease
   and hypertension, so it is never larger than total variation. For the
   same :math:`t`, the unordered bound is the stricter one, and on the
   release it chose the ordered distance is three times smaller. Choosing
   the ground distance is part of the privacy policy: it states which
   inferences count as disclosure.

9. The exponential mechanism: asthma by hand
--------------------------------------------

From :doc:`/api/gallery/privacy/differential/plot_21_exponential_mechanism`.
Compute by hand the probability of choosing asthma (count 78) at
:math:`\varepsilon = 0.5`, and check it against ``choice.probabilities``.

.. dropdown:: Solution

   .. doctest::

      >>> import math
      >>> people = csk.privacy.synthetic_population(500, seed=2007)
      >>> counts = [sum(p.condition == c for p in people) for c in csk.privacy.CONDITIONS]
      >>> counts
      [78, 92, 74, 76, 91, 89]
      >>> weights = [math.exp(0.5 * c / 2) for c in counts]
      >>> by_hand = weights[0] / sum(weights)
      >>> round(by_hand, 6)
      0.013068
      >>> choice = csk.privacy.exponential_mechanism(
      ...     csk.privacy.CONDITIONS, counts, 1.0, 0.5, seed=2007, samples=2000
      ... )
      >>> abs(choice.probabilities[0] - by_hand) < 1e-10
      True

   Each weight is :math:`\exp(\varepsilon u / 2\Delta u)` with
   :math:`\Delta u = 1`, so asthma's weight is :math:`e^{19.5}` against
   :math:`e^{23}` for diabetes. A gap of 14 patients becomes a factor
   :math:`e^{3.5} \approx 33`, and asthma is chosen about 1.3% of the time.
   Only the differences between counts matter: adding the same constant to
   every utility cancels in the normalization.

10. Narayanan-Shmatikov: popular films only
-------------------------------------------

From :doc:`/api/gallery/privacy/reidentification/plot_11_netflix_deanonymization`.
Give the attacker only popular films: build an auxiliary list from the
target's ratings of the 50 most rated films. How many ratings does the attack
now need to reach the eccentricity threshold?

.. dropdown:: Solution

   .. doctest::

      >>> data = csk.privacy.synthetic_ratings(500, 1000, seed=2008)
      >>> support = csk.privacy.item_support(data)
      >>> top = set(sorted(range(1000), key=lambda i: -support[i])[:50])
      >>> popular = [r for r in data.records[42] if r.item in top]
      >>> rare = [r for r in data.records[42] if r.item not in top]
      >>> len(popular), len(rare)
      (12, 8)
      >>> def needed(ratings):
      ...     return next(
      ...         c for c in range(1, len(ratings) + 1)
      ...         if csk.privacy.sparse_deanonymize(data, ratings[:c]).match == 42
      ...     )
      >>> needed(popular), needed(rare)
      (3, 2)

   Subscriber 42 rated 12 of the 50 most popular films. Taken in order,
   three of them single out the record, against two of the other films. The
   gap is small because these ratings are exact, but it shows the mechanism:
   the scoreboard weights each film by :math:`1/\log(1 + |\mathrm{supp}|)`,
   so a film many people rated adds little to the score and matches many
   records at once. Knowing that someone liked a blockbuster says little;
   knowing they rated an obscure film says a lot.

11. Homer: a larger pool
------------------------

From :doc:`/api/gallery/privacy/reidentification/plot_12_homer_genomic_mixture`.
Grow the pool from 50 to 400 participants with the same 10,000 SNPs. How
many members does the test still detect, and how many SNPs would restore the
power you saw with 50?

.. dropdown:: Solution

   .. doctest::

      >>> def study(snps, size):
      ...     frequencies = csk.privacy.population_frequencies(snps, seed=2008)
      ...     pool = csk.privacy.sample_genotypes(frequencies, size, seed=1)
      ...     reference = csk.privacy.pool_frequencies(
      ...         csk.privacy.sample_genotypes(frequencies, 500, seed=3)
      ...     )
      ...     mixture = csk.privacy.pool_frequencies(pool)
      ...     t = [csk.privacy.homer_test(g, mixture, reference).t_statistic for g in pool]
      ...     return sum(x > 3 for x in t), round(sum(t) / len(t), 1)
      >>> study(10000, 50)
      (50, 8.7)
      >>> study(10000, 400)
      (171, 2.9)
      >>> study(80000, 400)
      (400, 8.6)

   With 400 participants only 171 are detected, and the mean statistic
   drops from 8.7 to 2.9, just under the threshold. Each member's share of
   the pool frequencies falls like :math:`1/n`, the noise in each
   :math:`D_j` like :math:`1/\sqrt n`, and averaging over :math:`N` SNPs
   divides that noise by :math:`\sqrt N`, so :math:`T` scales roughly as
   :math:`\sqrt{N / n}`. Eight times the pool therefore needs
   eight times the SNPs: 80,000 SNPs bring the mean back to 8.6 and detect
   every member. Genotyping arrays measure hundreds of thousands of SNPs,
   which is why large pools were not safe.

12. Advanced composition: the crossover
---------------------------------------

From :doc:`/api/gallery/privacy/differential/plot_22_advanced_composition`.
Find the smallest number of queries :math:`k` at :math:`\varepsilon = 0.01`
and :math:`\delta' = 10^{-6}` for which advanced composition beats the basic
sum.

.. dropdown:: Solution

   .. doctest::

      >>> def advanced(k):
      ...     return csk.privacy.advanced_composition(0.01, 0.0, k, 1e-6).epsilon
      >>> k = next(k for k in range(1, 1000) if advanced(k) < 0.01 * k)
      >>> k, round(advanced(k), 4), round(0.01 * k, 2)
      (29, 0.286, 0.29)

   The advanced bound is about :math:`\sqrt{2k \ln(1/\delta')}\,\varepsilon`
   when :math:`\varepsilon` is small, and it beats :math:`k\varepsilon` once
   :math:`k > 2 \ln(1/\delta') \approx 27.6`, plus a little for the
   :math:`k\varepsilon(e^\varepsilon - 1)` term: :math:`k = 29`. The
   crossover depends on :math:`\delta'` and hardly on :math:`\varepsilon`.
   Advanced composition also pays :math:`\delta' = 10^{-6}`, so for a few
   queries the basic sum is both tighter and pure.

13. RAPPOR: one hash function
-----------------------------

From :doc:`/api/gallery/privacy/differential/plot_24_rappor`. Encode the same
clients with ``hashes=1``. What is :math:`\varepsilon_\infty`, and how does
the total error change?

.. dropdown:: Solution

   .. doctest::

      >>> import math
      >>> import random
      >>> candidates = [f"home{i}.test" for i in range(6)]
      >>> truth = dict(zip(candidates, (4000, 2500, 1500, 1000, 600, 400)))
      >>> values = [c for c, n in truth.items() for _ in range(n)]
      >>> random.Random(2014).shuffle(values)
      >>> def total_error(hashes):
      ...     reports = csk.privacy.rappor_encode(values, bits=64, hashes=hashes, seed=2014)
      ...     estimate = csk.privacy.rappor_decode(reports, candidates)
      ...     error = sum(abs(e - truth[c]) for c, e in zip(candidates, estimate.estimates))
      ...     return reports.epsilon, round(error)
      >>> epsilon, error = total_error(1)
      >>> abs(epsilon - 2 * math.log(3)) < 1e-10, round(epsilon, 3), error
      (True, 2.197, 2000)
      >>> total_error(2)[1]
      1884

   With one hash function :math:`\varepsilon_\infty = 2 \ln 3 \approx 2.20`,
   half the value for two: each client sets one bit instead of two, so the
   permanent randomization has half as much to hide. The total error grows
   only a little, from 1,884 to 2,000. With 64 bits and six candidates,
   one bit each still tells the candidates apart; with a large candidate
   list, a single hash would make collisions common and the regression
   ill-conditioned, which is why RAPPOR uses several.

14. DP-SGD: how long the budget lasts
-------------------------------------

From :doc:`/api/gallery/privacy/differential/plot_25_dp_sgd`. Keep
:math:`q = 0.01` and :math:`\sigma = 4`. How many steps can the training run
before the moments accountant passes :math:`\varepsilon = 2`?

.. dropdown:: Solution

   .. doctest::

      >>> def epsilon(steps):
      ...     return csk.privacy.moments_accountant(0.01, 4.0, steps, 1e-5).epsilon
      >>> epsilon(24644) <= 2 < epsilon(24645)
      True

   The accountant allows 24,644 steps, about 246 epochs at :math:`q = 0.01`.
   Raising the budget from the paper's 1.26 to 2, less than 1.6 times as
   much, buys almost 2.5 times as many steps. The RDP of the subsampled
   Gaussian adds up linearly over steps, but the conversion term
   :math:`\ln(1/\delta)/(\alpha - 1)` does not grow with them, so
   :math:`\varepsilon` rises more slowly than the number of steps.

15. Shokri: why more members hide each other
--------------------------------------------

From :doc:`/api/gallery/privacy/reidentification/plot_13_membership_inference`.
Train the non-private model on 2,000 members instead of 200. Why does the
advantage shrink even without noise?

.. dropdown:: Solution

   .. doctest::

      >>> def advantage(n):
      ...     members = csk.privacy.synthetic_records(n, seed=2017)
      ...     outsiders = csk.privacy.synthetic_records(n, seed=2018)
      ...     model = csk.privacy.train_histogram(members)
      ...     attack = csk.privacy.membership_inference(model, members, outsiders, seed=1)
      ...     return round(attack.advantage, 2)
      >>> advantage(200), advantage(2000)
      (0.49, 0.07)
      >>> [len(set(csk.privacy.synthetic_records(n, seed=2017).features)) for n in (200, 2000)]
      [140, 256]

   The model is a table over :math:`2^8 = 256` feature cells. With 200
   members, 140 cells are occupied by one or two records, so each cell's
   label frequencies are mostly one member's label, and the model is
   confidently right on exactly the records it saw. With 2,000 members every
   cell holds about eight records, its frequencies reflect the distribution
   rather than any one person, and outsiders from the same distribution get
   the same confidence. Removing one record barely moves its cell, which is
   the intuition behind differential privacy itself. More data reduces
   overfitting and so the leak, but it gives no guarantee: rare records in
   sparse cells stay exposed.

16. Rényi DP: releases within a budget
--------------------------------------

From :doc:`/api/gallery/privacy/differential/plot_23_renyi_dp`. How many
Gaussian releases at :math:`\sigma = 10` fit in a budget of
:math:`\varepsilon = 10` at :math:`\delta = 10^{-5}` under the RDP
accountant?

.. dropdown:: Solution

   .. doctest::

      >>> alphas = [1.5, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64]
      >>> curve = [csk.privacy.gaussian_rdp(a, 10.0) for a in alphas]
      >>> def epsilon(k):
      ...     return csk.privacy.rdp_account(curve, alphas, k, 1e-5).epsilon
      >>> round(epsilon(308), 3), round(epsilon(309), 3)
      (9.998, 10.018)

   308 releases fit; the 309th passes the budget. The total is
   :math:`k\alpha/(2\sigma^2) + \ln(1/\delta)/(\alpha - 1)`, minimized over
   the orders in the grid. Over a continuous :math:`\alpha` the optimum is
   :math:`\varepsilon \approx k/200 + \sqrt{2k\ln(10^5)}/10`, which would
   allow two more releases; the coarse grid costs a little budget.

17. Garfinkel, Abowd and Martindale: one more statistic
-------------------------------------------------------

From :doc:`/api/gallery/privacy/queries/plot_04_census_reconstruction`.
Suppose the bureau also published the youngest age in each group. Filter
``result.solutions`` by the youngest Black man's age and count how many
blocks remain. What does that say about adding "harmless" statistics?

.. dropdown:: Solution

   .. doctest::

      >>> R = csk.privacy.Resident
      >>> block = (
      ...     R(66, "F", "B"), R(84, "M", "B"), R(30, "M", "A"), R(36, "F", "A"),
      ...     R(8, "F", "A"), R(18, "M", "B"), R(24, "F", "A"),
      ... )
      >>> result = csk.privacy.census_reconstruct(csk.privacy.census_tables(block), max_age=90)
      >>> len(result.solutions)
      19
      >>> def youngest(s):
      ...     return min(r.age for r in s if r.sex == "M" and r.race == "B")
      >>> left = [s for s in result.solutions if youngest(s) == 18]
      >>> left == [tuple(sorted(block))]
      True

   The 19 blocks differ only in the two Black men, whose ages pair up as
   :math:`(12, 90), (13, 89), \dots, (30, 72)` to keep their mean of 51.
   Publishing one more number, the youngest age, leaves a single block: the
   true one, every resident recovered exactly. A statistic that looks
   harmless on its own can be the last equation a solver needs, which is why
   the Census Bureau moved to a mechanism whose guarantee covers every table
   it releases at once.
