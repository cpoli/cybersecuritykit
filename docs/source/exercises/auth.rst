Exercises: cybersecuritykit.auth
================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work. The problems
follow the order of :doc:`the history page </history/auth_breakthroughs>`.

1. Wilkes: what an unsalted file gives away
-------------------------------------------

From :doc:`/api/gallery/auth/storage/plot_10_wilkes_one_way_storage`. A file
has :math:`N` users who each pick one of :math:`V` equally likely passwords.
How many distinct digests do you expect, and how does that number tell an
attacker whether the users choose from a small set?

.. dropdown:: Solution

   .. doctest::

      >>> def distinct(V, N):
      ...     return V * (1 - (1 - 1 / V) ** N)
      >>> round(distinct(200, 150), 1)
      105.7
      >>> round(distinct(10**6, 150), 2)
      149.99

   A given password is missing from the file with probability
   :math:`(1 - 1/V)^N`, so the expected number of distinct digests is
   :math:`V\,(1 - (1 - 1/V)^N)`. When :math:`V` is much larger than :math:`N`
   almost every user has a digest of their own. A file with far fewer distinct
   digests than users therefore shows that the users choose from a small or
   skewed set, before a single password has been guessed. The example's 150
   users had 121 distinct digests, more than the uniform estimate of 105.7
   for :math:`V = 200` because decorated words widen the set, but still well
   short of 150.

2. Morris and Thompson: how far a 12-bit salt goes
--------------------------------------------------

From :doc:`/api/gallery/auth/storage/plot_01_salted_password_file`. With a
12-bit salt and :math:`N` users, how many distinct salts do you expect for
:math:`N = 200` and :math:`N = 10\,000`? At what point does the salt stop
multiplying the attacker's work by :math:`N`?

.. dropdown:: Solution

   .. doctest::

      >>> S = 2**12
      >>> [round(S * (1 - (1 - 1 / S) ** N), 1) for N in (200, 10_000)]
      [195.2, 3739.6]

   The same argument as in the previous exercise, with :math:`S = 4096`
   equally likely salts, gives :math:`S\,(1 - (1 - 1/S)^N)` distinct salts.
   For 200 users nearly every salt is different, so each guess costs about
   200 hashes. For 10,000 users there are only about 3,740 distinct salts, and
   the attacker's work per guess can never exceed 4,096 however large the
   file grows. A 12-bit salt stops multiplying the work by :math:`N` once
   :math:`N` approaches :math:`2^{12}`, which is why modern schemes use salts
   of 128 bits.

3. Lamport: checkpoints along the chain
---------------------------------------

From :doc:`/api/gallery/auth/otp/plot_11_lamport_hash_chains`. Recomputing
:math:`x_{n-k}` from :math:`s` costs the user :math:`n - k` hashes. Show that
storing :math:`\sqrt{n}` evenly spaced checkpoints of the chain cuts the cost
of any login to at most about :math:`\sqrt{n}` hashes.

.. dropdown:: Solution

   .. doctest::

      >>> import hashlib
      >>> n, step = 10_000, 100
      >>> chain = csk.auth.lamport_chain(b"user secret", n)
      >>> checkpoints = {i: chain[i] for i in range(0, n + 1, step)}
      >>> def recompute(i):
      ...     base = i - i % step
      ...     x = checkpoints[base]
      ...     for _ in range(i - base):
      ...         x = hashlib.sha256(x).digest()
      ...     return x, i - base
      >>> all(recompute(i)[0] == chain[i] for i in range(0, n, 37))
      True
      >>> max(recompute(i)[1] for i in range(n))
      99

   Keep :math:`x_0, x_{m}, x_{2m}, \dots` with :math:`m = \sqrt{n}`. Any
   :math:`x_i` is at most :math:`m - 1` hashes beyond the checkpoint below it,
   so a login costs fewer than :math:`\sqrt{n}` hashes and storage is
   :math:`\sqrt{n}` values. For :math:`n = 10\,000` that is 100 stored values
   and at most 99 hashes, against up to 9,999 without checkpoints. The
   checkpoints are secret, like :math:`s` itself: anyone who holds them can
   compute every future password.

4. Klein: which rule to try first
---------------------------------

From :doc:`/api/gallery/auth/cracking/plot_04_klein_mangling_rules`. Run each
rule on its own after ``identity`` and rank the rules by the number of new
passwords per extra guess. Which rule would you try first?

.. dropdown:: Solution

   .. doctest::

      >>> auth = csk.auth
      >>> corpus = auth.synthetic_corpus(300, vocabulary_size=200, seed=1990)
      >>> file = auth.password_file(
      ...     {f"user{i:03d}": p for i, p in enumerate(corpus)}, salt_bits=12, seed=1990
      ... )
      >>> words = auth.synthetic_vocabulary(200)
      >>> base = auth.dictionary_attack(file, words, ["identity"])
      >>> gains = {}
      >>> for rule in auth.RULES[1:]:
      ...     result = auth.dictionary_attack(file, words, ["identity", rule])
      ...     gains[rule] = (len(result.cracked) - len(base.cracked), result.guesses - base.guesses)
      >>> sorted(gains.items(), key=lambda item: -item[1][0] / item[1][1])[:3]
      [('append_digit', (47, 2000)), ('double', (1, 200)), ('capitalize', (0, 200))]

   ``append_digit`` costs ten guesses per word, the most of any rule, yet it
   finds 47 new passwords, about 2.4 per hundred extra guesses. Doubling finds
   one, and capitalization, upper case, reversal and leet find none, because
   the synthetic users decorate words mostly by appending digits. Ranking by
   yield per guess, not by the cost of the rule, is what later crackers do
   with rule sets learned from leaks. Klein's cheapest-first order is right
   only when the cheap rules also pay.

5. Daugman: a threshold for a watch list
----------------------------------------

From :doc:`/api/gallery/auth/biometrics/plot_17_daugman_iris_codes`. An airport
compares each traveller against a watch list of 10,000 enrolled irises.
Using ``daugman_false_match``, choose a threshold that keeps the chance of any
false match per traveller below one in a million.

.. dropdown:: Solution

   .. doctest::

      >>> def any_false_match(threshold, size=10_000):
      ...     return 1 - (1 - csk.auth.daugman_false_match(threshold)) ** size
      >>> ok = [t / 100 for t in range(20, 40) if any_false_match(t / 100) < 1e-6]
      >>> max(ok)
      0.3
      >>> f"{any_false_match(0.30):.1e}, {any_false_match(0.31):.1e}"
      '6.6e-07, 8.2e-06'

   With :math:`M` independent comparisons the chance of at least one false
   match is :math:`1 - (1 - \mathrm{FAR})^M \approx M \cdot \mathrm{FAR}`, so
   each comparison needs a false-accept rate below about :math:`10^{-10}`.
   The binomial tail gives :math:`6.6 \times 10^{-11}` at a distance of 0.30
   and :math:`8.2 \times 10^{-10}` at 0.31, so 0.30 is the loosest threshold
   on this grid. The single-comparison threshold of 0.32 used in the example
   would fail the watch list about 40 times in a million travellers. A
   stricter threshold raises the false-reject rate, which is why Daugman's
   deployments tightened the threshold as the database grew.

6. CHAP: why the server holds the secret
----------------------------------------

From :doc:`/api/gallery/auth/challenge/plot_14_chap_challenge_response`. CHAP
requires the server to store the secret itself, not a hash of it. Explain
why, and what a stolen server database gives an attacker compared with a
stolen salted password file.

.. dropdown:: Solution

   .. doctest::

      >>> auth = csk.auth
      >>> stolen = {"peer001": "kabo42"}
      >>> challenge = auth.chap_challenge(seed=2026)
      >>> forged = auth.chap_response(7, stolen["peer001"], challenge)
      >>> auth.chap_verify(7, "kabo42", challenge, forged)
      True

   The server checks :math:`\mathrm{MD5}(\text{id} \| \text{secret} \|
   \text{challenge})` for a challenge it has just chosen, so it must be able
   to compute that value from scratch: it needs the secret itself, not a
   fixed hash of it. A stolen CHAP database therefore answers any future
   challenge for every account at once, with no guessing at all. A stolen
   salted password file still has to be cracked guess by guess, and strong
   passwords survive. CHAP moves the risk from the link to the server's
   storage, which is the trade-off that later protocols such as SCRAM and
   PAKEs avoid.

7. bcrypt: keeping up with hardware
-----------------------------------

From :doc:`/api/gallery/auth/storage/plot_02_bcrypt_adaptive_cost`. A server
verifies one login in 100 ms at cost 12. What cost keeps that time if its
hardware becomes eight times faster, and how much does each guess cost an
attacker on the same hardware before and after?

.. dropdown:: Solution

   .. doctest::

      >>> auth = csk.auth
      >>> auth.adaptive_cost(2005, base_year=1999, base_cost=12, doubling_years=2.0)
      15
      >>> salt = b"16-byte-salt-xyz"
      >>> before, after = auth.eks_hash("kabo42", salt, 12), auth.eks_hash("kabo42", salt, 15)
      >>> round(after.work / before.work, 3)
      7.998

   The work doubles with each step of the cost, so eight times faster
   hardware is matched by :math:`\log_2 8 = 3` steps: cost 15. At cost 12 the
   new hardware hashes in 12.5 ms, so an attacker on it pays 12.5 ms per
   guess. After the server moves to cost 15 each guess costs 100 ms again,
   eight times more. The upgrade is applied to each account the next time its
   user logs in, since only then is the password available to rehash.

8. Oechslin: the cost of a lookup
---------------------------------

From :doc:`/api/gallery/auth/cracking/plot_05_oechslin_rainbow_tables`. Show
that a lookup in a rainbow table with chains of length :math:`t` needs at
most :math:`t(t+1)/2` hashes before checking false alarms, and compare it
with Hellman's :math:`t` tables of :math:`t` steps each.

.. dropdown:: Solution

   .. doctest::

      >>> t = 20
      >>> t * (t + 1) // 2, t * t
      (210, 400)
      >>> table = csk.auth.rainbow_table(4, chains=150, chain_length=t, alphabet="abcdef", seed=2003)
      >>> miss = csk.auth.rainbow_lookup(table, bytes(32))
      >>> miss.password is None and miss.hashes >= 210
      True

   The lookup tries each column :math:`j` in turn, from the last one back. To
   test whether the target lies in column :math:`j` it applies
   :math:`R_j, H, R_{j+1}, \dots` up to the end of the chain, which costs
   :math:`t - j + 1` steps, and compares the result with the stored ends.
   Summing over :math:`j = 1, \dots, t` gives :math:`t(t+1)/2`. Every match
   with a stored end also costs a chain rebuild from its start, which is why
   a miss with false alarms costs more than 210. Hellman's tables use one
   reduction per table, so a lookup costs :math:`t` steps in each of
   :math:`t` tables, :math:`t^2` in all. The rainbow table halves that and,
   more importantly, needs one table, which is where Oechslin's measured
   speed-up comes from.

9. HOTP: how many digits
------------------------

From :doc:`/api/gallery/auth/otp/plot_12_hotp_counter_codes`. A server allows
10 failed attempts before locking an account and a look-ahead of 10. How many
digits does the code need to keep the attacker's success below one in a
million?

.. dropdown:: Solution

   .. doctest::

      >>> p = {d: csk.auth.hotp_guess_probability(10, look_ahead=10, digits=d) for d in (6, 8, 9)}
      >>> {d: f"{v:.1e}" for d, v in p.items()}
      {6: '1.1e-04', 8: '1.1e-06', 9: '1.1e-07'}

   RFC 4226 bounds the success by :math:`s v / 10^{d}`, where the server
   accepts :math:`s = 11` counter values (the expected one and the 10 ahead)
   and the attacker has :math:`v = 10` attempts. The bound is
   :math:`110 / 10^{d}`, which needs :math:`d \ge 9` to drop below
   :math:`10^{-6}`; eight digits stop just short at :math:`1.1 \times
   10^{-6}`. Since the RFC allows at most nine digits, a real deployment would
   rather shorten the look-ahead or lock out sooner.

10. Weir: more training data
----------------------------

From :doc:`/api/gallery/auth/cracking/plot_06_weir_pcfg_guessing`. Train the
grammar on 200, 2,000 and 20,000 synthetic passwords and plot the fraction
cracked within 3,000 guesses. Why does more training data help less and less?

.. dropdown:: Solution

   .. doctest::

      >>> auth = csk.auth
      >>> target = auth.synthetic_corpus(300, vocabulary_size=150, seed=1)
      >>> file = auth.password_file({f"user{i:03d}": p for i, p in enumerate(target)}, salt_bits=12)
      >>> for n in (200, 2_000, 20_000):
      ...     model = auth.train_pcfg(auth.synthetic_corpus(n, vocabulary_size=150, seed=2009))
      ...     result = auth.guessing_attack(file, auth.pcfg_guesses(model, limit=3000).guesses)
      ...     print(n, f"{result.fraction:.1%}")
      200 59.7%
      2000 84.7%
      20000 86.0%

   Ten times more training data adds 25 points, and the next factor of ten
   adds little more than one. The common structures and terminals are learned
   from the first few thousand passwords; later ones mostly refine
   probabilities that are already close, or add rare terminals that a budget
   of 3,000 guesses never reaches. The remaining passwords use words or digit
   strings the grammar has not seen often enough to rank highly, and only a
   larger guess budget reaches them.

11. TOTP: when drift is rejected
--------------------------------

From :doc:`/api/gallery/auth/otp/plot_13_totp_clock_drift`. With a 30-second
step and a window of one step, after how many days does a token gaining
:math:`\delta` seconds a day first risk rejection without resynchronization?
Check your formula against ``totp_drift`` for :math:`\delta = 2, 5, 10`.

.. dropdown:: Solution

   .. doctest::

      >>> import math
      >>> for drift in (2.0, 5.0, 10.0):
      ...     result = csk.auth.totp_drift(b"shared token key", drift=drift, days=60)
      ...     print(drift, result.accepted.index(False), math.ceil(60 / drift))
      2.0 30 30
      5.0 12 12
      10.0 6 6

   After :math:`d` days the token is :math:`d\delta` seconds ahead. A login
   at a random moment of a step risks rejection as soon as :math:`d\delta`
   exceeds 30 seconds, that is after :math:`30/\delta` days, because the token
   may then be two steps ahead. A login exactly at the start of a step, as in
   the simulation, is rejected once the token has crossed two step boundaries,
   on day :math:`\lceil 60/\delta \rceil`. Either way the time to failure is
   inversely proportional to the drift, which is why the RFC recommends
   tracking each token's offset instead of widening the window.

12. Komanduri: a larger vocabulary
----------------------------------

From :doc:`/api/gallery/auth/metrics/plot_07_komanduri_composition_policies`.
Raise the vocabulary size from 1,000 to 10,000 for every policy. Which metric
moves most, and does the ranking of the policies change?

.. dropdown:: Solution

   .. doctest::

      >>> auth = csk.auth
      >>> def metrics(size):
      ...     return {
      ...         policy: auth.guessing_metrics(
      ...             auth.synthetic_corpus(3000, policy=policy, vocabulary_size=size, seed=2011)
      ...         )
      ...         for policy in auth.POLICIES
      ...     }
      >>> small, large = metrics(1000), metrics(10_000)
      >>> for policy in auth.POLICIES:
      ...     a, b = small[policy], large[policy]
      ...     print(f"{policy:15s} H {b.shannon - a.shannon:+.2f}  G {b.guesswork - a.guesswork:+.2f}")
      none            H +0.62  G +1.20
      basic8          H +0.21  G +0.37
      basic16         H +0.00  G +0.00
      comprehensive8  H +0.24  G +0.38
      >>> [max(m, key=lambda p: m[p].guesswork) for m in (small, large)]
      ['basic16', 'basic16']

   The guesswork :math:`\tilde G_{0.5}` moves most, and most of all with no
   policy, where the base word is the whole password. Ten times more words
   should add :math:`\log_2 10 \approx 3.3` bits to a uniform choice, but the
   users' Zipf popularity keeps most of them on the same few words, so the
   gain is about one bit. ``basic16`` does not move at all: 3,000 sixteen
   character passwords are already all different, and every metric is at
   the ceiling :math:`\log_2 3000 \approx 11.55` that a sample of this size
   can show. The ranking stays the same, with ``basic16`` first.

13. Bonneau: the online attacker's metric
-----------------------------------------

From :doc:`/api/gallery/auth/metrics/plot_08_bonneau_guessing_metrics`.
Compute :math:`\tilde\lambda_\beta` for :math:`\beta = 1, 10, 100` on the same
corpus, and explain why an online attacker limited to ten guesses per account
cares about :math:`\tilde\lambda_{10}` rather than :math:`H`.

.. dropdown:: Solution

   .. doctest::

      >>> from collections import Counter
      >>> counts = list(Counter(csk.auth.synthetic_corpus(5000, seed=2012)).values())
      >>> [round(csk.auth.success_rate_bits(counts, beta), 2) for beta in (1, 10, 100)]
      [4.18, 5.8, 8.03]
      >>> round(csk.auth.shannon_entropy(counts), 2)
      9.94

   An attacker with ten guesses per account breaks exactly the fraction
   :math:`\lambda_{10}` of accounts by trying the ten most popular passwords,
   and :math:`\tilde\lambda_{10} = 5.8` bits says that this is as easy as
   guessing a uniform 5.8-bit secret with ten tries. Shannon entropy, 9.94
   bits, is an average over the whole distribution, dominated by the long
   tail of rare passwords that the online attacker never reaches. The metrics
   rise with :math:`\beta` because the more guesses the attacker gets, the
   more of that tail counts.

14. Honeywords: staying undetected
----------------------------------

From :doc:`/api/gallery/auth/breach/plot_16_juels_rivest_honeywords`. With
:math:`k = 20`, how likely is a thief who tries one sweetword on each of
:math:`m` accounts to trigger no alarm at all? How many accounts can the
thief try before the chance of staying undetected falls below one in a
thousand?

.. dropdown:: Solution

   .. doctest::

      >>> k = 20
      >>> [(m, (1 / k) ** m) for m in (1, 2, 3)]
      [(1, 0.05), (2, 0.0025000000000000005), (3, 0.00012500000000000003)]
      >>> next(m for m in range(1, 10) if (1 / k) ** m < 1e-3)
      3

   Each attempt picks the real password with probability :math:`1/k`
   independently of the others, so no alarm in :math:`m` accounts has
   probability :math:`k^{-m}`. The second account leaves a 1-in-400 chance,
   and by the third it is below one in a thousand. Even if the thief could
   rank sweetwords better than chance, every extra account multiplies the
   risk, so a stolen file can be used against a few accounts at most without
   the site learning of the breach.

15. Argon2: does saving memory pay?
-----------------------------------

From :doc:`/api/gallery/auth/storage/plot_03_argon2_memory_hardness`. The
time-area product of an attack is its memory times its time. Compute it for
each point above, relative to the honest computation, and decide whether
saving memory ever pays off for this toy.

.. dropdown:: Solution

   .. doctest::

      >>> auth = csk.auth
      >>> result = auth.memory_hard_hash("kabo42", b"16-byte-salt-xyz", 256)
      >>> for k in (1, 2, 4, 8, 16):
      ...     cost = auth.tradeoff_attack(result, stored_every=k)
      ...     print(k, cost.memory_fraction, f"{cost.memory_fraction * cost.penalty:.2f}")
      1 1.0 1.00
      2 0.5 0.92
      4 0.25 2.52
      8 0.125 32.26
      16 0.0625 757.36

   Relative to the honest attacker, storing every :math:`k`-th block keeps
   memory :math:`1/k` and multiplies time by the penalty, so the time-area
   product is their product. Halving memory costs only 1.84 times the time
   and the product drops to 0.92, a small saving. Beyond that the penalty
   explodes, since a missing block's reference can itself be missing, and
   the product grows 2.5, 32 and 757-fold. For the real Argon2i the same
   effect forced the designers to raise the number of passes, after
   Corrigan-Gibbs, Boneh and Schechter found trade-off attacks with a
   product below one.

16. Wang et al.: the top ten guesses
------------------------------------

From :doc:`/api/gallery/auth/metrics/plot_09_wang_zipf_law`. Under the fitted
law, what fraction of accounts does an online attacker break with the top 10
guesses? Compare the prediction with the corpus itself.

.. dropdown:: Solution

   .. doctest::

      >>> from collections import Counter
      >>> counts = list(Counter(csk.auth.synthetic_corpus(20000, exponent=0.8, seed=2017)).values())
      >>> fit = csk.auth.zipf_fit(counts, min_count=5)
      >>> predicted = sum(fit.constant / r**fit.exponent for r in range(1, 11)) / sum(counts)
      >>> actual = sum(sorted(counts, reverse=True)[:10]) / sum(counts)
      >>> f"{predicted:.3f}, {actual:.3f}"
      '0.098, 0.107'

   The fitted law predicts that the ten most popular passwords cover
   :math:`\sum_{r \le 10} C r^{-s} / N \approx 9.8\%` of accounts, against
   10.7% in the corpus. The fit is made on the log scale over hundreds of
   ranks, and the very top ranks sit slightly above the line, so the law
   underestimates the online attacker a little. An attacker allowed ten
   guesses per account still breaks about one account in ten.

17. WebAuthn: the second check
------------------------------

From :doc:`/api/gallery/auth/challenge/plot_15_webauthn_origin_binding`.
Suppose a browser bug let the phishing page set the RP ID to
``example.test``. Which check in ``webauthn_verify`` would still reject the
relayed assertion, and why does that check depend on the browser too?

.. dropdown:: Solution

   .. doctest::

      >>> auth = csk.auth
      >>> authenticator = auth.webauthn_register("example.test", seed=2019)
      >>> challenge = b"server challenge 2"
      >>> relayed = auth.webauthn_get(
      ...     authenticator, "https://login.example.test", challenge, rp_id="example.test"
      ... )
      >>> relayed.origin
      'https://login.example.test'
      >>> auth.webauthn_verify(authenticator.credential, relayed, challenge, "https://example.test")
      False

   The assertion carries the origin the browser saw, signed together with the
   challenge, and the relying party rejects any origin other than its own.
   Here a page on another origin obtained a valid signature, but the signed
   origin names that page, so ``https://example.test`` refuses it. The check
   rests on the browser again: it is the browser that writes the origin into
   the client data, so a browser bug that also lied about the origin would
   defeat both checks. WebAuthn trusts the browser and the authenticator; it
   removes trust only in the user's reading of the address bar.
