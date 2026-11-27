Exercises: cybersecuritykit.detection
=====================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work.

1. Aho-Corasick: a signature inside a signature
-----------------------------------------------

From :doc:`/api/gallery/detection/signatures/plot_01_aho_corasick`.
Add a sixth signature that is a suffix of another (say ``passwd``). How do
the failure links make the automaton report it without reading the text
twice?

.. dropdown:: Solution

   .. doctest::

      >>> detection = csk.detection
      >>> signatures = [b"/etc/passwd", b"cmd.exe", b"<script>", b"TOY-EXPLOIT", b"../"]
      >>> text = (
      ...     b"GET /index.html HTTP/1.1\r\nHost: www.example.test\r\n\r\n"
      ...     b"GET /cgi-bin/view?file=../../etc/passwd HTTP/1.1\r\nHost: www.example.test\r\n\r\n"
      ...     b"POST /form HTTP/1.1\r\nHost: www.example.test\r\n\r\nname=<script>alert(1)</script>"
      ... )
      >>> five = detection.aho_corasick_search(detection.aho_corasick(signatures), text)
      >>> six = detection.aho_corasick_search(detection.aho_corasick(signatures + [b"passwd"]), text)
      >>> len(text), five.steps, six.steps
      (205, 240, 245)
      >>> sorted((m.start, m.pattern) for m in six.matches if b"passwd" in m.pattern)
      [(80, b'/etc/passwd'), (85, b'passwd')]

   The automaton still reads each of the 205 bytes once; the few extra steps
   are failure transitions inside the new ``passwd`` branch of the trie. Both
   matches end on the same byte. When the automaton reaches the state for
   ``/etc/passwd``, its failure link points at the state for ``passwd`` (the
   longest proper suffix that is also in the trie), and the construction
   copies that state's output into the longer one. So one state reports both
   patterns at once, and the text is never re-scanned from position 85.

2. Boyer-Moore: the worst case
------------------------------

From :doc:`/api/gallery/detection/signatures/plot_02_boyer_moore`.
Construct a text and pattern on which Boyer-Moore must examine almost every
byte. Which rule fails to give a long shift there?

.. dropdown:: Solution

   .. doctest::

      >>> detection = csk.detection
      >>> text = b"a" * 1000
      >>> {p: detection.boyer_moore(p, text).steps for p in (b"b" + b"a" * 9, b"ab" * 5)}
      {b'baaaaaaaaa': 1000, b'ababababab': 991}

   With ``b`` followed by nine ``a`` the comparison from the right matches
   nine bytes and fails on the tenth, so every text byte is examined. The
   bad-character rule is the one that fails: the mismatched text byte is an
   ``a``, which occurs right before the pattern's end, so it allows a shift of
   one. The good suffix ``aaaaaaaaa`` gives no help either, because it never
   recurs in the pattern. With ``abababab`` the very first comparison fails on
   an ``a``, no suffix has matched, and the bad-character shift is again one.
   Boyer-Moore's sublinear behaviour depends on mismatching bytes that are
   rare in the pattern; repetitive text and patterns take it away.

3. Snort: a rule that fires only on the scan
--------------------------------------------

From :doc:`/api/gallery/detection/signatures/plot_03_snort_rules`.
Rewrite the SYN rule so it fires only on the scan. Which header field or
option separates the scanner's SYNs from the clients', and would that hold
against a scanner that changes it?

.. dropdown:: Solution

   .. doctest::

      >>> detection, network = csk.detection, csk.network
      >>> normal = network.benign_traffic(60.0, 4.0, seed=1)
      >>> servers = sorted({p.dst for p in normal.packets if p.dport == 80})
      >>> scan = network.scan_traffic("198.51.100.7", servers[:1], range(1, 41), start=20.0, seed=2)
      >>> traffic = network.merge_traffic(normal, scan)
      >>> sorted({p.dport for p in normal.packets if p.dst in servers})
      [80]
      >>> def fired(rule):
      ...     alerts = detection.snort(traffic, [rule]).alerts
      ...     return len(alerts), sum(a.is_attack for a in alerts)
      >>> fired('alert tcp any any -> any 1:79 (msg:"low port SYN"; flags:S; sid:2;)')
      (40, 40)
      >>> fired('alert tcp 198.51.100.0/24 any -> any any (msg:"outside SYN"; flags:S; sid:2;)')
      (40, 40)

   Every benign client opens port 80, while the scan touches ports 1 to 40,
   so the destination port separates them; so does the source address, since
   the clients sit in 192.0.2.0/24. Both rules catch all 40 scan SYNs and no
   benign one. Neither holds against a scanner that adapts: one that also
   probes port 80, or sweeps from inside 192.0.2.0/24, escapes the first or
   the second. Header rules only describe what one attacker happened to do;
   a scan is better recognised by behaviour, many failed connections from
   one source, as Bro and the threshold random walk do.

4. Polygraph: a benign request with the worm's token
----------------------------------------------------

From :doc:`/api/gallery/detection/signatures/plot_04_polygraph`.
Add a benign upload whose body happens to end with the worm's longest
token, ``\x13\x37\x13\x37 HTTP/1.1`` and the Host header. Which signature
class gains false positives, and why do the other two keep none?

.. dropdown:: Solution

   .. doctest::

      >>> detection = csk.detection
      >>> worms = detection.polymorphic_worm(10, seed=1)
      >>> benign = [
      ...     b"GET /%s HTTP/1.1\r\nHost: www.example.test\r\n\r\n" % page
      ...     for page in (b"index.html", b"news", b"about", b"toy.cgi?q=weather", b"style.css")
      ... ]
      >>> upload = b"GET /files/key\x13\x37\x13\x37 HTTP/1.1\r\nHost: www.example.test\r\n\r\n"
      >>> {
      ...     kind: round(detection.polygraph_signature(worms, benign + [upload], kind=kind).false_positives, 3)
      ...     for kind in detection.SIGNATURE_KINDS
      ... }
      {'longest': 0.167, 'conjunction': 0.0, 'subsequence': 0.0}

   The longest-substring signature is a single token, and the upload contains
   it, so one of the six benign requests matches. The conjunction also needs
   ``GET /toy.cgi?q=`` and ``\xde\xad\xbe\xef``, which the upload lacks; the
   subsequence needs all three tokens in order. Polygraph's point is that
   the invariant bytes of a polymorphic worm are individually short and
   common, and only their combination is rare in benign traffic.

5. Denning: one metric at a time
--------------------------------

From :doc:`/api/gallery/detection/anomaly/plot_01_denning`.
Restrict ``metrics`` to one audit metric at a time. Which metric alone
catches the masqueraders with the fewest false alarms at d = 2, and why?

.. dropdown:: Solution

   .. doctest::

      >>> detection = csk.detection
      >>> log = detection.audit_log(8, 20, masquerades=4, attack_from=10, seed=1)
      >>> train = [r for r in log if r.day < 10]
      >>> test = [r for r in log if r.day >= 10]
      >>> detection.denning_model(train, test, d=2.0).confusion
      Confusion(tp=4, fp=26, tn=50, fn=0)
      >>> for metric in detection.AUDIT_METRICS:
      ...     c = detection.denning_model(train, test, d=2.0, metrics=[metric]).confusion
      ...     print(f"{metric:>8}: caught {c.tp}/4, false alarms {c.fp}")
          hour: caught 4/4, false alarms 7
           cpu: caught 4/4, false alarms 10
         files: caught 4/4, false alarms 12
      failures: caught 4/4, false alarms 4

   Every metric alone catches all four masqueraders, so the difference is in
   the false alarms, and failed logins win with four. A masquerader guesses
   at commands and passwords, so failures are far outside a user's profile,
   while a genuine user's failures stay near zero with little spread. Using
   all four metrics together flags a session when any one is unusual, so the
   false alarms add up to 26: with Chebyshev's bound, each extra metric is
   another chance for an honest session to stray by d standard deviations.

6. Forrest: how much normal behaviour is enough?
------------------------------------------------

From :doc:`/api/gallery/detection/anomaly/plot_02_forrest_ngrams`.
Train with only two normal runs. Do fresh normal runs still score zero?
How many training runs does the model need before false alarms vanish?

.. dropdown:: Solution

   .. doctest::

      >>> detection = csk.detection
      >>> fresh = [detection.syscall_trace(8, seed=100 + s) for s in range(30)]
      >>> def false_alarms(k):
      ...     model = detection.ngram_model([detection.syscall_trace(8, seed=s) for s in range(k)], n=6)
      ...     return sum(detection.ngram_score(model, t).mismatches > 0 for t in fresh)
      >>> {k: false_alarms(k) for k in (1, 2, 3, 4, 5, 6)}
      {1: 30, 2: 24, 3: 19, 4: 14, 5: 10, 6: 0}

   With two training runs, 24 of the 30 fresh normal runs contain a 6-gram the
   model has never seen. The count falls as more runs fill in the program's
   rare branches, and reaches zero at six. Forrest and her colleagues found
   the same in practice: the normal database must cover every code path a
   program normally takes, and until it does, rare but legitimate behaviour
   looks exactly like an intrusion.

7. Isolation forest: masking and subsampling
--------------------------------------------

From :doc:`/api/gallery/detection/anomaly/plot_03_isolation_forest`.
Shrink ``sample_size`` to 16 and grow the exfiltration group to 100 flows.
Which setting isolates a dense cluster of anomalies better, and why does
subsampling help against masking?

.. dropdown:: Solution

   .. doctest::

      >>> import random
      >>> detection = csk.detection
      >>> rng = random.Random(1)
      >>> normal = [(rng.gauss(4.0, 1.0), rng.gauss(1.5, 0.4)) for _ in range(500)]
      >>> exfil = [(rng.gauss(40.0, 5.0), rng.gauss(12.0, 2.0)) for _ in range(100)]
      >>> labels = [False] * 500 + [True] * 100
      >>> for size in (256, 16):
      ...     forest = detection.isolation_forest(normal + exfil, trees=100, sample_size=size, seed=1)
      ...     scores = detection.isolation_scores(forest, normal + exfil)
      ...     auc = detection.roc_curve(scores, labels).auc
      ...     print(size, round(auc, 3), round(min(scores[500:]), 3), round(max(scores[:500]), 3))
      256 0.975 0.525 0.639
      16 1.0 0.653 0.559

   With 256-point subsamples each tree sees about 40 exfiltration flows,
   which form a cluster of their own and need several splits to separate:
   the weakest anomaly scores 0.525, below the most unusual normal flow.
   That is masking. A 16-point subsample holds only two or three of them, so
   one split cuts them off from the normal mass, every anomaly scores above
   every normal flow and the AUC is 1. Liu, Ting and Zhou made small
   subsamples the default for exactly this reason.

8. ROC: how good must a detector be?
------------------------------------

From :doc:`/api/gallery/detection/statistics/plot_01_roc_curves`.
How far apart, in standard deviations, must the score distributions be
for a detector to catch 90% of attacks at a false-alarm rate of 0.1%?

.. dropdown:: Solution

   .. doctest::

      >>> from statistics import NormalDist
      >>> detection = csk.detection
      >>> z = NormalDist().inv_cdf
      >>> d = z(0.9) - z(0.001)
      >>> round(d, 2)
      4.37
      >>> curve = detection.binormal_roc(d, points=2001)
      >>> fpr, tpr = min(zip(curve.fpr, curve.tpr), key=lambda pt: abs(pt[0] - 0.001))
      >>> round(fpr, 4), round(tpr, 2)
      (0.001, 0.9)

   For two unit-variance normal distributions with means d apart, the
   threshold at false-alarm rate :math:`\alpha` sits :math:`z(1 - \alpha)`
   above the benign mean and catches :math:`\Phi(d - z(1 - \alpha))` of the
   attacks. Setting that to 0.9 gives
   :math:`d' = z(0.9) + z(0.999) \approx 1.28 + 3.09 = 4.37`. Most of the
   separation is spent on the false-alarm rate, not on the detection rate.

9. Base rate: does the detection rate matter?
---------------------------------------------

From :doc:`/api/gallery/detection/statistics/plot_02_base_rate_fallacy`.
With a detection rate of 0.7 instead of 1, what false-alarm rate keeps
:math:`P(I \mid A)` at 2/3 for Axelsson's base rate? How much does the
detection rate matter compared with the false-alarm rate?

.. dropdown:: Solution

   .. doctest::

      >>> detection = csk.detection
      >>> for tpr in (1.0, 0.7):
      ...     print(tpr, f"{detection.required_false_alarm_rate(2e-5, tpr, 2 / 3):.2e}")
      1.0 1.00e-05
      0.7 7.00e-06

   From Bayes' theorem the required false-alarm rate is
   :math:`P(A \mid \neg I) = P(A \mid I)\,P(I)\,(1 - p) / (p\,(1 - P(I)))`
   for a target precision p, so it is proportional to the detection rate.
   Losing 30% of the detections tightens the requirement by only 30%, from
   1e-5 to 7e-6. The false-alarm rate is the factor that has to move by
   orders of magnitude, because the base rate of 2e-5 multiplies the
   detection rate and leaves it no leverage.

10. CUSUM: the weakest flood
----------------------------

From :doc:`/api/gallery/detection/statistics/plot_03_cusum_syn_flood`.
Lower the flood rate step by step. What is the weakest flood the default
drift and threshold still detect within ten seconds, and what does
raising the drift do to it?

.. dropdown:: Solution

   .. doctest::

      >>> detection, network = csk.detection, csk.network
      >>> normal = network.benign_traffic(60.0, 10.0, seed=1)
      >>> def alarm(rate, drift):
      ...     flood = network.syn_flood_traffic(
      ...         "203.0.113.10", start=30.0, duration=10.0, rate=float(rate), seed=2
      ...     )
      ...     result = detection.syn_fin_cusum(network.merge_traffic(normal, flood), drift=drift)
      ...     return result.alarm_time if result.detected else None
      >>> {rate: alarm(rate, 0.5) for rate in (50, 20, 10, 8, 6, 5, 4)}
      {50: 31.0, 20: 32.0, 10: 34.0, 8: 35.0, 6: 38.0, 5: 39.0, 4: None}
      >>> {rate: alarm(rate, 1.0) for rate in (10, 8, 6)}
      {10: 35.0, 8: 37.0, 6: None}

   At the default drift a flood of 5 SYNs a second, starting at 30 s, raises
   the alarm at 39 s, inside the ten seconds; 4 a second is never detected.
   The drift is subtracted from every interval's normalized SYN-FIN
   difference before it is accumulated, so raising it to 1 absorbs more of
   a small flood: the weakest detected flood rises to 8 a second, and every
   alarm comes later. The drift buys fewer false alarms on benign bursts at
   the price of missing slow floods, the trade Wang, Zhang and Shin tune.

11. Threshold random walk: a scanner that sometimes succeeds
------------------------------------------------------------

From :doc:`/api/gallery/detection/statistics/plot_04_threshold_random_walk`.
Let a third of the scanned addresses answer on port 445. How many attempts
does the walk now need, and how does that compare with Wald's estimate for
a scanner whose success rate equals that fraction?

.. dropdown:: Solution

   .. doctest::

      >>> detection, network = csk.detection, csk.network
      >>> targets = [network.host_address(2, i) for i in range(20, 60)]
      >>> live = targets[::3]
      >>> scan = network.merge_traffic(
      ...     network.scan_traffic(
      ...         "198.51.100.7", live, [445], open_ports=[445], start=10.0, rate=2.0, seed=2
      ...     ),
      ...     network.scan_traffic(
      ...         "198.51.100.7", [t for t in targets if t not in live], [445],
      ...         start=10.0, rate=2.0, seed=3,
      ...     ),
      ... )
      >>> normal = network.benign_traffic(60.0, 5.0, servers=6, seed=1)
      >>> result = detection.threshold_random_walk(network.merge_traffic(normal, scan))
      >>> [(d.decision, d.attempts) for d in result.decisions if d.source == "198.51.100.7"]
      [('scanner', 32)]
      >>> round(len(live) / len(targets), 2)
      0.35
      >>> round(detection.trw_expected_attempts(theta1=0.35).scanner, 2)
      9.44

   The scanner is still caught, but only after 32 attempts. Wald's estimate
   for a scanner that really succeeds with :math:`\theta_1 = 0.35` is about
   9.4, but the walk here is still tuned for :math:`\theta_1 = 0.2`: every
   success moves it a long step toward the benign threshold, and at a 35%
   success rate the failures only just outweigh them, so the walk drifts to
   the scanner threshold slowly. The closer a scanner's success rate comes to
   the benign :math:`\theta_0 = 0.8`, the less each observation says, and
   the longer any sequential test must wait.

12. Stoll: the careful intruder
-------------------------------

From :doc:`/api/gallery/detection/monitoring/plot_01_stoll_honeypot`.
A careful intruder only connects to hosts named in DNS answers he has seen.
Which simulated traffic would the decoy then miss, and what bait, like
Stoll's SDInet files, would draw him in?

.. dropdown:: Solution

   .. doctest::

      >>> detection, network = csk.detection, csk.network
      >>> normal = network.benign_traffic(60.0, 4.0, seed=1)
      >>> known = sorted({p.dst for p in normal.packets if p.dst.startswith("203.")})
      >>> known
      ['203.0.113.10', '203.0.113.11', '203.0.113.53']
      >>> careful = network.scan_traffic("198.51.100.7", known, [22], start=5.0, seed=2)
      >>> missed = detection.honeypot(network.merge_traffic(normal, careful), ["203.0.113.44"])
      >>> missed.sources, missed.confusion.fn
      ((), 1)
      >>> baited = network.scan_traffic("198.51.100.7", known + ["203.0.113.44"], [22], start=5.0, seed=2)
      >>> detection.honeypot(network.merge_traffic(normal, baited), ["203.0.113.44"]).sources
      ('198.51.100.7',)

   The intruder probes only the two web servers and the resolver, so the
   decoy at 203.0.113.44 never sees him and the attack is a false negative.
   A decoy catches only intruders who look for it, so it has to be
   advertised where the attacker looks: a DNS name for it, a host entry or
   a configuration file on a compromised machine that mentions it. Stoll
   did this with invented SDInet files, too interesting to leave alone.
   Because no legitimate user is told about the bait, any contact with it is
   still free of false alarms.

13. Bro: a distributed port scan
--------------------------------

From :doc:`/api/gallery/detection/monitoring/plot_02_bro_events`.
Spread the scan over four sources, ten ports each. Does the default policy
still raise a ``PortScan`` notice? Write the change to the policy that
would, and say what it costs in false alarms.

.. dropdown:: Solution

   .. doctest::

      >>> detection, network = csk.detection, csk.network
      >>> normal = network.benign_traffic(60.0, 4.0, seed=1)
      >>> scans = [
      ...     network.scan_traffic(
      ...         f"198.51.100.{7 + i}", ["203.0.113.10"], range(1 + 10 * i, 11 + 10 * i),
      ...         start=20.0, seed=2 + i,
      ...     )
      ...     for i in range(4)
      ... ]
      >>> traffic = network.merge_traffic(normal, *scans)
      >>> def scanners(threshold):
      ...     notices = detection.bro(traffic, scan_threshold=threshold).notices
      ...     return sorted((a.src, a.is_attack) for a in notices if a.kind == "PortScan")
      >>> scanners(20)
      []
      >>> scanners(10)  # doctest: +NORMALIZE_WHITESPACE
      [('198.51.100.10', True), ('198.51.100.7', True),
       ('198.51.100.8', True), ('198.51.100.9', True)]

   Each source fails only ten times, half the default threshold of 20, so the
   policy stays silent. Lowering ``scan_threshold`` to 10 names all four.
   The simulated clients never fail a connection, so here the change costs
   nothing, but on a real network a client whose server is down, or a
   misconfigured service retrying, also collects ten failures; the lower the
   threshold, the more of them become notices. Bro's answer is that the
   policy is a script: a site can count failures per destination as well as
   per source, which catches four sources sweeping one host without
   lowering the per-source bar.

14. Ptacek and Newsham: the decoy segment
-----------------------------------------

From :doc:`/api/gallery/detection/monitoring/plot_03_ptacek_newsham_evasion`.
Print the packets of the first/last evasion. Which segment is the decoy,
and how would a monitor that knew the host's policy (Shankar and Paxson's
active mapping) avoid normalizing?

.. dropdown:: Solution

   .. doctest::

      >>> detection = csk.detection
      >>> trick = detection.overlap_evasion(nids_policy="first", host_policy="last")
      >>> [(p.seq, p.payload) for p in trick.packets]
      [(1000, b'TOY-E'), (1005, b'xxxxxx'), (1005, b'XPLOIT')]
      >>> trick.nids_stream, trick.host_stream
      (b'TOY-Exxxxxx', b'TOY-EXPLOIT')
      >>> mapped = detection.overlap_evasion(nids_policy="last", host_policy="last")
      >>> mapped.evaded, mapped.nids_stream
      (False, b'TOY-EXPLOIT')

   The decoy is the second segment, ``xxxxxx`` at sequence number 1005. The
   third segment covers the same bytes. A monitor that keeps the first copy
   reassembles the harmless ``TOY-Exxxxxx``, while the host keeps the last
   copy and receives ``TOY-EXPLOIT``. Active mapping probes each protected
   host once to learn its overlap policy, then reassembles that host's
   streams with the same policy, as in the last call. The monitor sees what
   the host sees, without rewriting the traffic the way a normalizer does.

15. Alert correlation: one incident per scanner
-----------------------------------------------

From :doc:`/api/gallery/detection/monitoring/plot_04_alert_correlation`.
Raise the threshold until each target gets its own meta-alert. Which
feature weight would you change, instead, to keep one incident per
scanner however many hosts it touches?

.. dropdown:: Solution

   .. doctest::

      >>> detection, network = csk.detection, csk.network
      >>> normal = network.benign_traffic(60.0, 2.0, seed=1)
      >>> targets = [network.host_address(2, i) for i in range(20, 30)]
      >>> scan = network.scan_traffic("198.51.100.7", targets, [22, 23], start=10.0, seed=2)
      >>> traffic = network.merge_traffic(normal, scan)
      >>> rule = 'alert tcp 198.51.100.0/24 any -> 203.0.113.0/24 any (msg:"scan"; flags:S;)'
      >>> stream = sorted(
      ...     detection.snort(traffic, [rule]).alerts
      ...     + detection.bro(traffic, scan_threshold=5).notices,
      ...     key=lambda a: a.time,
      ... )
      >>> {t: len(detection.correlate_alerts(stream, threshold=t).meta_alerts) for t in (0.85, 0.9)}
      {0.85: 1, 0.9: 21}
      >>> weights = {"src": 3.0, "dst": 0.0, "dport": 1.0, "kind": 1.0, "time": 2.0}
      >>> len(detection.correlate_alerts(stream, threshold=0.8, weights=weights).meta_alerts)
      1

   Up to 0.85 the whole scan is one meta-alert; at 0.9 the 21 alerts fall
   apart, one each, because alerts on different targets differ in their
   destination feature. To keep one incident per scanner regardless of how
   many hosts it touches, set the destination weight to zero and raise the
   source weight, as Valdes and Skinner do for scans: the expected
   similarity of the destination feature is low for this attack class, so
   it should not vote.

16. McHugh: a rule that survives the move
-----------------------------------------

From :doc:`/api/gallery/detection/evaluation/plot_01_mchugh_artifacts`.
The ``state`` rule survives the move. What false-alarm rate does it have
in the field, and what benign traffic would make it fail too?

.. dropdown:: Solution

   .. doctest::

      >>> import dataclasses
      >>> detection, network = csk.detection, csk.network
      >>> targets = [network.host_address(2, i) for i in range(20, 60)]
      >>> lab = detection.flows(
      ...     network.merge_traffic(
      ...         network.benign_traffic(60.0, 2.0, seed=1),
      ...         network.scan_traffic("198.51.100.7", targets, [22], start=5.0, seed=2),
      ...     )
      ... )
      >>> field = detection.flows(
      ...     network.merge_traffic(
      ...         network.benign_traffic(60.0, 2.0, seed=3),
      ...         network.scan_traffic("192.0.2.77", targets, [22], start=5.0, seed=4),
      ...     )
      ... )
      >>> rule = detection.one_feature_rule(lab, field, "state")
      >>> sorted(rule.attack_values), rule.test.fpr
      (['REJ'], 0.0)
      >>> refused = detection.flows(
      ...     network.scan_traffic("192.0.2.12", ["203.0.113.10"], [80], seed=5)
      ... )
      >>> down = [dataclasses.replace(f, label="benign") for f in refused]
      >>> detection.one_feature_rule(lab, field + tuple(down), "state").test.fp
      1

   The rule flags rejected connections and has no false alarms in the field,
   because every simulated benign connection succeeds. Real benign traffic
   is not so tidy: a client reaching a server that is down, or a port that
   was closed after a reconfiguration, produces exactly the same ``REJ``
   flow, here relabelled as benign. The rule only works because the
   synthetic background lacks failures, which is McHugh's criticism of the
   DARPA data in another form.

17. Sommer and Paxson: retraining on a growing network
------------------------------------------------------

From :doc:`/api/gallery/detection/evaluation/plot_02_closed_world`.
Retrain the detector on weeks one and two together and test on a week
three with eight servers. Does retraining ever catch up, and what attack
could hide inside the services it has learned?

.. dropdown:: Solution

   .. doctest::

      >>> detection, network = csk.detection, csk.network
      >>> week1 = detection.flows(network.benign_traffic(60.0, 2.0, servers=2, seed=1))
      >>> week2 = detection.flows(network.benign_traffic(60.0, 2.0, servers=6, seed=2))
      >>> week3 = detection.flows(network.benign_traffic(60.0, 2.0, servers=8, seed=3))
      >>> attack = detection.flows(
      ...     network.scan_traffic("198.51.100.7", ["203.0.113.99"], [23], seed=3)
      ... )
      >>> for train in (week1, week1 + week2):
      ...     result = detection.closed_world_detector(train, week3 + attack)
      ...     print(result.confusion.tp, result.confusion.fp, len(result.novel_benign))
      1 58 6
      1 24 2
      >>> inside = detection.flows(
      ...     network.scan_traffic(
      ...         "198.51.100.7", ["203.0.113.10"], [80], open_ports=[80], seed=4
      ...     )
      ... )
      >>> detection.closed_world_detector(week1 + week2, inside).confusion.fn
      1

   Retraining helps, from 58 false alarms to 24, but the detector is always a
   week behind: the two servers added in week three are new again, and a
   network that keeps growing keeps producing novel benign services. An
   attack that uses a learned service, here a connection to the known web
   server on port 80, is invisible to it, however malicious its payload.
   Sommer and Paxson's point is that novelty is not maliciousness: anomaly
   detection works when the normal world is closed, and networks are not.
