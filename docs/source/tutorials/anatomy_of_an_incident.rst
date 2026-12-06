Anatomy of an incident
======================

A simulated network suffers two attacks: a scan, then a SYN flood. We build
the traffic with :mod:`cybersecuritykit.network`, detect it with
:mod:`cybersecuritykit.detection`, and decide what defending it is worth with
:mod:`cybersecuritykit.risk`. All the addresses are in the RFC 5737
documentation ranges and no packet leaves Python.

.. doctest::

   >>> n, d = csk.network, csk.detection
   >>> server = n.host_address(1, 10)
   >>> scanner = n.host_address(2, 66)
   >>> server, scanner
   ('198.51.100.10', '203.0.113.66')
   >>> benign = n.benign_traffic(60, 20, seed=1)

1. The scan
-----------

Before attacking, the intruder probes 20 hosts for a telnet service. Most
probes fail. Jung, Paxson, Berger and Balakrishnan (2004) noted that benign
hosts mostly connect to servers that exist, so a run of failures is evidence
of a scanner. Their threshold random walk (TRW) updates a likelihood ratio
after each attempt and decides as soon as it crosses a bound:

.. doctest::

   >>> targets = [n.host_address(1, i) for i in range(100, 120)]
   >>> scan = n.scan_traffic(scanner, targets, [23], start=10, rate=5, seed=3)
   >>> d.threshold_random_walk(n.merge_traffic(benign, scan)).scanners
   ('203.0.113.66',)

Only the scanner is flagged; the benign hosts are not.

2. The flood
------------

Next, the attacker sends 200 spoofed SYN packets a second to the server for
ten seconds. Each opens a half-open connection that is never completed.
Wang, Zhang and Shin (2002) detected such floods by the imbalance between SYNs
and FINs, using a CUSUM change detector:

.. doctest::

   >>> flood = n.syn_flood_traffic(server, start=30, duration=10, rate=200, seed=2)
   >>> alarm = d.syn_fin_cusum(n.merge_traffic(benign, flood))
   >>> alarm.detected, alarm.alarm_time
   (True, 31.0)
   >>> d.syn_fin_cusum(benign).detected
   False

The alarm comes a second after the flood begins, and benign traffic alone
raises none.

Detecting the flood is not the same as surviving it. A server that stores
every half-open connection fills its backlog; Bernstein's SYN cookies (1996)
encode the connection state in the sequence number instead, so nothing is
stored until the client answers:

.. doctest::

   >>> plain = n.syn_flood(syncookies=False)
   >>> cookies = n.syn_flood(syncookies=True)
   >>> plain.legit_served, cookies.legit_served, cookies.legit_attempts
   (3, 329, 329)

3. How much to trust the alarm
------------------------------

Axelsson (2000) pointed out that intrusions are rare, so even an excellent
detector raises mostly false alarms. With one intrusion in 100,000 events, a
99% detection rate and a false-alarm rate of one in 10,000:

.. doctest::

   >>> base = d.bayesian_detection_rate(1e-5, 0.99, 1e-4)
   >>> round(base.p_intrusion_given_alarm, 3), round(base.false_per_true)
   (0.09, 10)

Only about one alarm in eleven is real. Every alarm costs analyst time, which
is a cost the next section has to count.

4. What defence is worth
------------------------

The classic annual loss expectancy multiplies each threat's cost by its
yearly rate of occurrence:

.. doctest::

   >>> Threat = csk.risk.Threat
   >>> ale = csk.risk.annual_loss_expectancy([
   ...     Threat("web outage", 200_000, 0.25, 4),
   ...     Threat("database breach", 1_000_000, 0.6, 0.1),
   ... ])
   >>> ale.total
   260000.0

Gordon and Loeb (2002) asked how much to spend to reduce a breach
probability. For their first class of breach functions the optimum never
exceeds :math:`1/e` of the expected loss:

.. doctest::

   >>> gl = csk.risk.gordon_loeb(0.5, 1_000_000, 1e-5)
   >>> round(gl.investment), round(gl.breach_probability, 3), round(gl.bound)
   (123607, 0.224, 183940)
   >>> gl.investment < gl.bound
   True

What this shows
---------------

* The attacks are simulated traffic, not tools (:doc:`/history/network_breakthroughs`).
* Detection works when it models how benign traffic behaves, and its value
  depends on base rates (:doc:`/history/detection_breakthroughs`).
* Whether a defence is worth deploying is an economic question
  (:doc:`/history/risk_breakthroughs`).
