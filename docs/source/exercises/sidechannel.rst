Exercises: cybersecuritykit.sidechannel
=======================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is run
by the documentation build, so its code is known to work.

1. Kocher's timing attack under noise
-------------------------------------

From :doc:`/api/gallery/sidechannel/timing/plot_01_kocher_timing`. Raise the
device noise to 4 and lower the number of messages until the attack fails. How
does the number of timings needed grow with the noise?

.. dropdown:: Solution

   .. doctest::

      >>> keys = csk.protocols.rsa_keygen(48, seed=3)
      >>> device = csk.sidechannel.modexp_timing_device(keys.private, noise=4.0, seed=1)
      >>> [
      ...     csk.sidechannel.kocher_timing_attack(keys.public, device, messages=m, seed=0).success
      ...     for m in (2000, 8000)
      ... ]
      [False, True]

   The 2000 timings that sufficed at noise 1 are no longer enough; 8000 are.
   Each bit decision compares two mean times whose difference is a fixed
   fraction of a time unit, and the standard error of a mean of :math:`N`
   noisy timings is :math:`\sigma/\sqrt{N}`. Keeping the decision equally
   reliable therefore needs :math:`N \propto \sigma^2`: four times the noise
   costs about sixteen times the timings, though the data-dependent variance
   of the other operations keeps the growth below that bound here.

2. Brumley-Boneh: neighbourhood against repeats
-----------------------------------------------

From :doc:`/api/gallery/sidechannel/timing/plot_02_brumley_boneh`. Shrink the
neighbourhood to 8. Does the attack still succeed? Then raise ``samples`` to 8
at the smaller neighbourhood: which costs fewer queries?

.. dropdown:: Solution

   .. doctest::

      >>> keys = csk.protocols.rsa_keygen(128, seed=0)
      >>> def run(neighborhood, samples):
      ...     server = csk.sidechannel.crt_timing_server(keys.private, noise=1.0, seed=1)
      ...     r = csk.sidechannel.brumley_boneh_attack(
      ...         keys.public, server, neighborhood=neighborhood, samples=samples
      ...     )
      ...     return r.success, r.queries
      >>> run(64, 1), run(8, 1), run(8, 8)
      ((True, 6656), (False, 880), (False, 7040))

   Neither small-neighbourhood variant succeeds, even though the one with
   repeated samples spends more queries than the full attack. Repeating a
   query only averages out the measurement noise. The larger source of
   variance is the data: the Montgomery reductions of each particular
   ciphertext. Only different ciphertexts, the neighbourhood, average that
   away.

3. Bernstein's attack on a different machine
--------------------------------------------

From :doc:`/api/gallery/sidechannel/timing/plot_03_bernstein_cache_timing`.
Profile the reference on a different machine model (``machine=1``) from the
target. What happens to the ranks, and why does the attack need an identical
machine?

.. dropdown:: Solution

   .. doctest::

      >>> secret = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
      >>> reference = csk.sidechannel.cache_timing_device(bytes(16), machine=1, seed=1)
      >>> target = csk.sidechannel.cache_timing_device(secret, seed=2)
      >>> result = csk.sidechannel.bernstein_attack(
      ...     reference, bytes(16), target, measurements=8192, seed=0
      ... )
      >>> result.key == secret, sum(r == 0 for r in result.ranks(secret))
      (False, 0)

   No byte is recovered, and the true bytes sit at scattered ranks. The
   attack correlates the target's timing profile, indexed by
   :math:`p_j`, with the reference's, indexed by :math:`p_j \oplus k_j`. That
   only works if both profiles share the same shape. The shape comes from
   which table lines collide in the cache of that particular machine, so a
   different machine has a different, unrelated profile.

4. Lucky Thirteen with fewer repeats
------------------------------------

From :doc:`/api/gallery/sidechannel/timing/plot_04_lucky_thirteen`. Lower
``repeats`` to 1 and raise the receiver noise to 0.5. How many bytes are still
right? How many repeats bring the attack back?

.. dropdown:: Solution

   .. doctest::

      >>> enc_key, mac_key = bytes(range(16)), bytes(range(16, 32))
      >>> record = csk.sidechannel.tls_cbc_seal(enc_key, mac_key, b"GET / HTTP/1.1\r\n", seed=1)
      >>> receive = csk.sidechannel.lucky13_receiver(enc_key, mac_key, noise=0.5, seed=4)
      >>> def attack(repeats):
      ...     return csk.sidechannel.lucky13_attack(
      ...         receive, record[:16], record[16:32], count=6, known=b"\r\n",
      ...         repeats=repeats, seed=0,
      ...     ).plaintext
      >>> attack(1)[-2:], attack(1)[:4] == b"/1.1"
      (b'\r\n', False)
      >>> attack(4)
      b'/1.1\r\n'

   With one timing per guess only the two bytes given as ``known`` survive.
   The timing gap is a single extra compression function, which is comparable
   to noise 0.5, so a lone measurement picks the wrong guess most of the time.
   Four repeats, averaged, recover every byte again.

5. The noise limit of simple power analysis
-------------------------------------------

From :doc:`/api/gallery/sidechannel/power/plot_01_simple_power_analysis`.
Raise the trace noise until the attack fails. What noise level does it
tolerate, and why does the gap between the two burst heights decide it?

.. dropdown:: Solution

   .. doctest::

      >>> keys = csk.protocols.rsa_keygen(64, seed=2)
      >>> def works(noise, seed=3):
      ...     trace = csk.sidechannel.modexp_power_trace(keys.private, 42, noise=noise, seed=seed)
      ...     return csk.sidechannel.spa_attack(keys.public, trace).success
      >>> works(0.1), [works(0.15, s) for s in range(5)], works(0.2)
      (True, [True, True, True, False, True], False)
      >>> csk.sidechannel.MULTIPLY_LEVEL - csk.sidechannel.SQUARE_LEVEL
      0.6000000000000001

   The attack is reliable at noise 0.1, works on most traces at 0.15 and fails
   from 0.2 on. It must label every one of the roughly hundred bursts
   correctly, and one wrong label ruins the exponent. The bursts are averaged
   only over their few samples, so their mean levels scatter around 1.0 and
   1.6. Once that scatter reaches a fraction of the 0.6 gap, some burst
   crosses the boundary between the two clusters.

6. DPA on another bit
---------------------

From :doc:`/api/gallery/sidechannel/power/plot_02_differential_power_analysis`.
Use ``bit=3`` instead of bit 0. Which bytes now fail at 600 traces, and which
wrong guesses win? Compare them with the correct byte in binary.

.. dropdown:: Solution

   .. doctest::

      >>> key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
      >>> traces = csk.sidechannel.aes_power_traces(key, 600, noise=1.0, seed=1)
      >>> def failing(t, bit):
      ...     return [b for b in range(16) if csk.sidechannel.dpa_attack(t, b, bit=bit).key_byte != key[b]]
      >>> failing(traces, 3)
      []
      >>> failing(traces.head(300), 0), failing(traces.head(300), 3)
      ([0, 4, 6, 10, 12], [4, 5, 11, 12, 15])

   At 600 traces bit 3 recovers every byte, just like bit 0. Halving the
   traces makes both fail on about five bytes, and on different bytes.
   Comparing the wrong winners with the right bytes in binary shows no
   pattern. A difference of means on one S-box output bit is a single bit of
   :math:`\mathrm{HW}`, so every bit is an equally good selector. Through the
   S-box, nearby key guesses predict unrelated bits, so the wrong winners are
   effectively random.

7. Templates against DPA and CPA
--------------------------------

From :doc:`/api/gallery/sidechannel/power/plot_03_template_attack`. Find the
fewest victim traces with which the template attack still wins, and compare it
with the number DPA needs on the same byte.

.. dropdown:: Solution

   .. doctest::

      >>> profiling = csk.sidechannel.aes_power_traces(bytes(16), 3000, seed=1)
      >>> templates = csk.sidechannel.build_templates(profiling, bytes(16), 5, points=2)
      >>> victim = csk.sidechannel.aes_power_traces(bytes(range(16)), 600, seed=2)
      >>> [csk.sidechannel.template_attack(templates, victim.head(n)).rank(5) for n in (1, 2, 3)]
      [2, 0, 0]
      >>> counts = [10, 20, 40, 80, 160, 320, 600]
      >>> [csk.sidechannel.dpa_attack(victim.head(n), 5).rank(5) for n in counts]
      [84, 33, 78, 11, 1, 1, 0]
      >>> [csk.sidechannel.cpa_attack(victim.head(n), 5).rank(5) for n in counts[:3]]
      [10, 0, 0]

   Two victim traces suffice for the templates; DPA needs all 600 and CPA
   about 20. The templates already know the full distribution of the
   leaking samples for every value, learned on a device the attacker
   controls. Each victim trace is then a likelihood test against those
   distributions, not one more sample towards a statistic estimated from
   scratch.

8. CPA against DPA on every byte
--------------------------------

From :doc:`/api/gallery/sidechannel/power/plot_04_correlation_power_analysis`.
Repeat the comparison for all 16 key bytes. On average how many traces does
each attack need before every rank is 0?

.. dropdown:: Solution

   .. doctest::

      >>> key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
      >>> traces = csk.sidechannel.aes_power_traces(key, 600, noise=1.0, seed=1)
      >>> def needed(attack, byte, counts):
      ...     ranks = [attack(traces.head(n), byte).rank(key[byte]) for n in counts]
      ...     return next(n for i, n in enumerate(counts) if not any(ranks[i:]))
      >>> cpa = [needed(csk.sidechannel.cpa_attack, b, [10, 20, 40, 80]) for b in range(16)]
      >>> dpa = [needed(csk.sidechannel.dpa_attack, b, [80, 160, 320, 600]) for b in range(16)]
      >>> sum(cpa) / 16, sum(dpa) / 16
      (25.625, 362.5)

   Counted as the first trace count from which the rank stays 0, CPA needs
   about 26 traces per byte and DPA about 360, more than ten times as many.
   (Each attack only scans counts near its own range, which keeps the run
   short; over the full range 10 to 600 the averages are the same.)
   DPA uses one bit of the predicted value and throws away the other seven.
   CPA correlates with the whole Hamming weight, which is what the device
   actually leaks.

9. Verifying RSA-CRT signatures
-------------------------------

From :doc:`/api/gallery/sidechannel/faults/plot_01_bellcore_rsa_crt`. The
usual countermeasure is to verify each signature before releasing it. Write a
signer that does so and show that the attack now returns ``success=False``.

.. dropdown:: Solution

   .. doctest::

      >>> keys = csk.protocols.rsa_keygen(128, seed=5)
      >>> faulty = csk.sidechannel.faulty_crt_signer(keys.private, seed=1)
      >>> n, e, d = keys.public.n, keys.public.e, keys.private.d
      >>> def verified(m):
      ...     s = faulty(m)
      ...     return s if pow(s, e, n) == m else pow(m, d, n)
      >>> s = verified(1000)
      >>> pow(s, e, n) == 1000, csk.sidechannel.bdl_fault_attack(keys.public, 1000, s).success
      (True, False)

   The verifying signer releases only correct signatures, recomputing
   without CRT when the check fails; a real device would rather refuse to
   answer. For a correct signature :math:`s^e - m \equiv 0` modulo both
   primes, so :math:`\gcd(s^e - m, n) = n` and the attack learns nothing.
   The check costs one public exponentiation, cheap with a small :math:`e`.

10. Faults per key byte
-----------------------

From :doc:`/api/gallery/sidechannel/faults/plot_02_differential_fault_analysis`.
How many faults on average does each key byte need before one candidate is
left? Measure it over several device seeds.

.. dropdown:: Solution

   .. doctest::

      >>> key = bytes(range(16))
      >>> def faults_needed(seed):
      ...     device = csk.sidechannel.aes_fault_device(key, seed=seed)
      ...     runs = []
      ...     while csk.sidechannel.dfa_attack(runs).key is None:
      ...         runs.append(device(bytes([len(runs) % 256]) * 16))
      ...     return len(runs)
      >>> needed = [faults_needed(seed) for seed in range(5)]
      >>> needed, sum(needed) / 5 / 16
      ([95, 76, 109, 104, 100], 6.05)

   About 100 faults in total, six per byte. Each fault hits a random byte,
   so the last byte to reach a single candidate sets the total; that
   coupon-collector effect raises the count above the two or three faults
   one byte needs in isolation.

11. Second-order CPA under noise
--------------------------------

From :doc:`/api/gallery/sidechannel/countermeasures/plot_01_masking`. Raise
the noise to 1.0. How many more traces does the second-order attack need,
compared with first-order CPA on the unmasked device?

.. dropdown:: Solution

   .. doctest::

      >>> key = bytes(range(16))
      >>> masked = csk.sidechannel.aes_power_traces(key, 200, noise=1.0, masked=True, seed=4)
      >>> [csk.sidechannel.second_order_cpa(masked.head(n), 2).rank(2) for n in (50, 100, 200)]
      [2, 0, 0]
      >>> plain = csk.sidechannel.aes_power_traces(key, 40, noise=1.0, seed=4)
      >>> [csk.sidechannel.cpa_attack(plain.head(n), 2).rank(2) for n in (10, 20, 40)]
      [126, 2, 0]

   The second-order attack needs about 100 traces where first-order CPA on
   the unmasked device needs about 40. The product of two noisy samples has
   the noise variance squared in it, so the gap widens quickly with the
   noise; at noise 0.3 both attacks succeed within a few dozen traces.

12. The leaking probe set of a two-share gadget
-----------------------------------------------

From :doc:`/api/gallery/sidechannel/countermeasures/plot_02_isw_probing`.
Print the leaking probe set of the ISW gadget with two shares and two probes.
Which secret does that pair of wires reveal, and why can no two-share gadget
avoid it?

.. dropdown:: Solution

   .. doctest::

      >>> result = csk.sidechannel.probing_check("isw", 2, 2)
      >>> result.secure, result.leaking_set
      (False, ('a0', 'a1'))
      >>> a = csk.sidechannel.boolean_shares(1, 2, seed=1)
      >>> a[0] ^ a[1]
      1

   The two probes read both shares of the input :math:`a`, and their XOR is
   :math:`a` itself; the product :math:`a \wedge b` is not needed to break
   the gadget. With :math:`d` shares, :math:`d` probes can always land on
   every share of one input. A two-share gadget can therefore resist at most
   one probe, whatever it computes.

13. Higher-order leakage assessment
-----------------------------------

From :doc:`/api/gallery/sidechannel/countermeasures/plot_03_tvla`. The masked
device passes the first-order test but falls to second-order CPA. Square the
centred traces sample by sample and run the test again, then multiply the
centred mask and masked-value samples instead.

.. dropdown:: Solution

   .. doctest::

      >>> key = bytes(range(16))
      >>> fixed = csk.sidechannel.aes_power_traces(key, 2000, fixed=bytes(16), masked=True, seed=1)
      >>> random = csk.sidechannel.aes_power_traces(key, 2000, masked=True, seed=2)
      >>> def centred(t):
      ...     means = [sum(col) / t.count for col in zip(*t.traces)]
      ...     return [[x - m for x, m in zip(row, means)] for row in t.traces]
      >>> def combine(t, f):
      ...     return csk.sidechannel.PowerTraces(t.plaintexts, tuple(tuple(f(r)) for r in centred(t)))
      >>> def square(r):
      ...     return [x * x for x in r]
      >>> def product(r):
      ...     return [r[j] * r[16 + j] for j in range(16)]
      >>> csk.sidechannel.tvla(combine(fixed, square), combine(random, square)).leaks
      False
      >>> bivariate = csk.sidechannel.tvla(combine(fixed, product), combine(random, product))
      >>> bivariate.leaks, bivariate.max_abs_t > 10
      (True, True)

   Squaring each sample finds nothing: every single sample holds one share,
   and a share's distribution, and so its variance, is the same for fixed
   and random inputs. The secret lies only in the joint distribution of the
   mask and the masked value, so the test must combine the two samples where
   they leak. The centred product does so, and the fixed-versus-random test
   then exceeds the 4.5 threshold by far.

14. Van Eck: how many frames
----------------------------

From :doc:`/api/gallery/sidechannel/emanations/plot_01_van_eck`. Average fewer
frames. From how many frames on can you still read the letters, and when does
the line period itself go wrong?

.. dropdown:: Solution

   .. doctest::

      >>> glyphs = [
      ...     "..........................",
      ...     "..#....#...######.........",
      ...     "..#....#.....##...........",
      ...     "..#....#.....##...........",
      ...     "..######.....##...........",
      ...     "..#....#.....##...........",
      ...     "..#....#.....##...........",
      ...     "..#....#...######.........",
      ...     "..........................",
      ... ]
      >>> image = [[float(c == "#") for c in row] for row in glyphs]
      >>> def view(frames):
      ...     signal = csk.sidechannel.raster_emanation(
      ...         image, frames=frames, blanking=8, noise=1.0, seed=2
      ...     )
      ...     result = csk.sidechannel.van_eck_reconstruct(signal, rows=len(image))
      ...     if result.line_period != 34:
      ...         return result.line_period
      ...     return sum(
      ...         (v > 0.5) != (w == 1.0)
      ...         for got, want in zip(result.image, image)
      ...         for v, w in zip(got, want)
      ...     )
      >>> view(2), view(4)
      (67, 46)
      >>> [view(f) for f in (8, 16, 32)]
      [8, 1, 0]
      >>> view(1)
      Traceback (most recent call last):
          ...
      ValueError: ...

   With 2 or 4 frames the autocorrelation peaks at the wrong lag (67 and 46
   samples instead of 34), and the image is sheared beyond reading. A single
   frame cannot be analysed at all, since the period search needs a repeat.
   From 8 frames on the period is right and the letters are legible with 8
   wrong pixels, falling to 1 at 16 frames and none at 32. Averaging
   :math:`F` frames cuts the noise by :math:`\sqrt{F}`.

15. Keystroke timing over many seeds
------------------------------------

From :doc:`/api/gallery/sidechannel/emanations/plot_02_keystroke_timing`. Type
each word with ten different seeds. How often does the typed word rank first,
and which words are confused with each other?

.. dropdown:: Solution

   .. doctest::

      >>> from collections import Counter
      >>> words = ["dragon", "monkey", "shadow", "master", "qwerty", "sunset", "freedom", "summer"]
      >>> guesses = [
      ...     (w, csk.sidechannel.keystroke_attack(
      ...         csk.sidechannel.keystroke_latencies(w, seed=s), words
      ...     ).candidates[0])
      ...     for w in words
      ...     for s in range(10)
      ... ]
      >>> sum(w == g for w, g in guesses)
      48
      >>> Counter((w, g) for w, g in guesses if w != g).most_common(2)
      [(('dragon', 'monkey'), 3), (('monkey', 'dragon'), 3)]

   The typed word comes first 48 times out of 80, against 10 for random
   guessing among eight words. The confusions are between words of the same
   length whose key pairs fall into similar classes, such as alternating
   hands: dragon and monkey swap most often, and master is read as shadow
   and summer as dragon.

16. Acoustic cryptanalysis: repeats and noise
---------------------------------------------

From :doc:`/api/gallery/sidechannel/emanations/plot_03_acoustic_cryptanalysis`.
Lower ``repeats`` until the attack starts failing on some keys. How does the
needed number of repeats change with the noise?

.. dropdown:: Solution

   .. doctest::

      >>> def successes(noise, repeats):
      ...     count = 0
      ...     for ks in range(5):
      ...         keys = csk.protocols.rsa_keygen(64, seed=ks)
      ...         device = csk.sidechannel.acoustic_decryption_device(keys.private, noise=noise, seed=2)
      ...         count += csk.sidechannel.acoustic_attack(keys.public, device, repeats=repeats).success
      ...     return count
      >>> [successes(0.2, r) for r in (1, 2, 4)]
      [0, 2, 5]
      >>> [successes(0.5, r) for r in (4, 16)]
      [1, 4]

   Over five keys, noise 0.2 needs 4 repeats for every key. At noise 0.5
   even 16 repeats leave one key unbroken. Every bit of :math:`q` is decided
   from the mean sound level of a decryption, and averaging :math:`r`
   repeats shrinks its noise by :math:`\sqrt{r}`. So at 2.5 times the noise,
   about six times the repeats are needed for the same margin.
