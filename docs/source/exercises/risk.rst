Exercises: cybersecuritykit.risk
================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work.

1. Fault trees: a third power feed
----------------------------------

From :doc:`/api/gallery/risk/trees/plot_01_fault_tree`. Add a third power
feed, so the power branch needs all three feeds to fail. How much does the
outage probability fall, and which event now dominates?

.. dropdown:: Solution

   .. doctest::

      >>> B, Gate = csk.risk.BasicEvent, csk.risk.Gate
      >>> power = Gate("and", (B("power_a"), B("power_b"), B("power_c")))
      >>> outage = Gate("or", (power, B("disk"), Gate("and", (B("disk"), B("fan")))))
      >>> p = {"power_a": 0.1, "power_b": 0.1, "power_c": 0.1, "disk": 0.02, "fan": 0.2}
      >>> result = csk.risk.fault_tree_analysis(outage, p)
      >>> round(result.probability, 5), round(result.rare_event_bound, 5)
      (0.02098, 0.021)
      >>> [sorted(c) for c in result.cut_sets]
      [['disk'], ['power_a', 'power_b', 'power_c']]

   The outage probability falls from 0.0298 to 0.02098. The power cut set
   drops from 0.01 to 0.001, so the single disk, at 0.02, now causes almost
   all of the risk. A fourth feed would buy almost nothing; the next dollar
   belongs to the disk.

2. ALE: is the sprinkler worth it?
----------------------------------

From :doc:`/api/gallery/risk/loss/plot_01_annual_loss_expectancy`. A
sprinkler system costing 3,000 a year halves the exposure factor of fire. Is
it worthwhile? What fire rate would make it break even?

.. dropdown:: Solution

   .. doctest::

      >>> T = csk.risk.Threat
      >>> before = [
      ...     T("fire", 500_000, 0.5, 0.01),
      ...     T("data entry error", 20_000, 0.05, 250),
      ...     T("laptop theft", 8_000, 1.0, 2),
      ... ]
      >>> after = [T("fire", 500_000, 0.25, 0.01), before[1], before[2]]
      >>> value = csk.risk.safeguard_value(before, after, annual_cost=3_000)
      >>> value.ale_before - value.ale_after, value.net_benefit, value.worthwhile
      (1250.0, -1750.0, False)
      >>> 3_000 / (500_000 * (0.5 - 0.25))
      0.024

   The sprinkler cuts the fire ALE from 2,500 to 1,250 a year, which does not
   pay for its 3,000 cost. It breaks even when the fire saving equals the
   cost, :math:`125{,}000 \times \text{ARO} = 3{,}000`: a fire once every 42
   years rather than once a century.

3. Attack trees: the door or the combination?
---------------------------------------------

From :doc:`/api/gallery/risk/trees/plot_02_attack_trees`. Which single
defence, protecting the door against cutting or hiding the written
combination, raises the cost of the cheapest attack more, and what do both
together give?

.. dropdown:: Solution

   .. doctest::

      >>> B, Gate = csk.risk.BasicEvent, csk.risk.Gate
      >>> safe = Gate("or", (
      ...     B("pick lock"),
      ...     B("cut open"),
      ...     Gate("and", (B("eavesdrop"), B("bribe"))),
      ...     Gate("and", (B("find written combo"), B("open with combo"))),
      ... ))
      >>> costs = {"pick lock": 30.0, "cut open": 10.0, "eavesdrop": 20.0,
      ...          "bribe": 60.0, "find written combo": 40.0, "open with combo": 1.0}
      >>> for blocked in ({"cut open"}, {"find written combo"},
      ...                 {"cut open", "find written combo"}):
      ...     print(sorted(blocked), csk.risk.cheapest_attack(safe, costs, blocked).cost)
      ['cut open'] 30.0
      ['find written combo'] 10.0
      ['cut open', 'find written combo'] 30.0

   Hiding the combination changes nothing, because finding it was never the
   cheapest attack; together with the door it still changes nothing, because
   picking the lock (30) is now cheapest. Only defences on the cheapest path
   raise the attacker's cost, which is the point of computing it.

4. Windows of vulnerability: a later script
-------------------------------------------

From :doc:`/api/gallery/risk/vulnerabilities/plot_01_windows_of_vulnerability`.
Keep the slow patch rate but move the script from day 40 to day 80. How many
intrusions are avoided, and what fraction still comes after the patch?

.. dropdown:: Solution

   .. doctest::

      >>> early = csk.risk.vulnerability_window(1_000, 10, 20, 40, 120, seed=2026)
      >>> late = csk.risk.vulnerability_window(1_000, 10, 20, 80, 120, seed=2026)
      >>> sum(early.intrusions), sum(late.intrusions)
      (410, 60)
      >>> round(late.after_patch_fraction, 3), late.peak_day
      (0.933, 82)

   Forty more days of patching leave far fewer vulnerable hosts when the
   script arrives, so intrusions fall from 410 to 60. Almost all of them
   still come after the patch was released: as Arbaugh, Fithen and McHugh
   found, the damage is done by automation against hosts that never
   patched, not by the expert attacks before the patch.

5. Attack graphs: a new exploit
-------------------------------

From :doc:`/api/gallery/risk/attack_graphs/plot_01_attack_graphs`. Add an
exploit "vpn credential reuse" from ``user@ws.test`` straight to
``root@db.test``. Is patching the local overflow still enough on its own?
What are the new minimal critical sets?

.. dropdown:: Solution

   .. doctest::

      >>> E = csk.risk.Exploit
      >>> exploits = [
      ...     E("phish", frozenset({"internet"}), frozenset({"user@ws.test"})),
      ...     E("sshd overflow", frozenset({"internet"}), frozenset({"root@web.test"})),
      ...     E("rsh trust", frozenset({"root@web.test"}), frozenset({"user@db.test"})),
      ...     E("smb share", frozenset({"user@ws.test"}), frozenset({"user@db.test"})),
      ...     E("local overflow", frozenset({"user@db.test"}), frozenset({"root@db.test"})),
      ...     E("vpn credential reuse", frozenset({"user@ws.test"}),
      ...       frozenset({"root@db.test"})),
      ... ]
      >>> patched = [e for e in exploits if e.name != "local overflow"]
      >>> csk.risk.attack_graph({"internet"}, patched, "root@db.test").reachable
      True
      >>> for c in csk.risk.minimal_critical_sets({"internet"}, exploits, "root@db.test"):
      ...     print(sorted(c))
      ['local overflow', 'phish']
      ['local overflow', 'vpn credential reuse']
      ['phish', 'rsh trust']
      ['phish', 'sshd overflow']
      ['rsh trust', 'smb share', 'vpn credential reuse']
      ['smb share', 'sshd overflow', 'vpn credential reuse']

   The new exploit is a second route to the goal that bypasses the local
   overflow, so the single-exploit critical set disappears. The cheapest
   fixes are now pairs, such as the local overflow with phishing, which cuts
   the workstation off from both routes.

6. Gordon-Loeb: more productive security spending
-------------------------------------------------

From :doc:`/api/gallery/risk/economics/plot_01_gordon_loeb`. Double the
productivity ``alpha`` of security spending. Does the optimal investment
double, halve, or do something else? Is it still below vL/e?

.. dropdown:: Solution

   .. doctest::

      >>> base = csk.risk.gordon_loeb(0.5, 1_000_000, 1e-5)
      >>> better = csk.risk.gordon_loeb(0.5, 1_000_000, 2e-5)
      >>> round(base.investment), round(better.investment)
      (123607, 108114)
      >>> better.investment < better.bound, round(better.breach_probability, 4)
      (True, 0.1581)

   It falls, by about 13%. Each dollar now buys more protection, so the firm
   reaches a lower breach probability (0.158 instead of 0.224) with less
   money. The bound :math:`vL/e` does not depend on ``alpha`` and still holds.

7. Interdependent security: stronger contagion
----------------------------------------------

From :doc:`/api/gallery/risk/economics/plot_02_interdependent_security`.
Raise the contagion probability ``q`` to 0.6. Where does the band of two
equilibria start now, and why does stronger contagion widen it?

.. dropdown:: Solution

   .. doctest::

      >>> for cost in (35, 40, 60, 100, 105):
      ...     print(cost, csk.risk.interdependent_security(0.1, 0.6, 1_000, cost).equilibria)
      35 ('II',)
      40 ('II', 'NN')
      60 ('II', 'NN')
      100 ('II', 'NN')
      105 ('NN',)

   Not investing is an equilibrium once the cost reaches
   :math:`p(1 - q)L = 40`, down from 70. When the other firm does not invest,
   its breaches reach you with probability 0.6, so your own investment
   protects you less and is worth less. Investing stays an equilibrium up to
   :math:`pL = 100`, so the band of two equilibria now runs from 40 to 100.

8. Free riding: one careless user
---------------------------------

From :doc:`/api/gallery/risk/economics/plot_03_free_riding`. Under the
weakest link, add a fourth user who values security at only 1. What happens
to the equilibrium level?

.. dropdown:: Solution

   .. doctest::

      >>> three = csk.risk.free_riding([2.0, 4.0, 8.0], [1.0] * 3, "weakest link")
      >>> four = csk.risk.free_riding([1.0, 2.0, 4.0, 8.0], [1.0] * 4, "weakest link")
      >>> round(three.nash_level, 3), four.nash_level, round(four.optimal_level, 3)
      (0.693, 0.0, 1.322)

   The new user's best effort is :math:`\ln(1/1) = 0`, everyone else matches
   the weakest link, and the system has no security at all, although the
   social optimum is still 1.32. A large system built from many components
   is as weak as its least-motivated owner, which is why Varian argued for
   making that owner liable.

9. CVSS: a Medium network bug
-----------------------------

From :doc:`/api/gallery/risk/vulnerabilities/plot_02_cvss`. Find a vector
whose base score is in the "Medium" band (4.0-6.9) with network access and
high confidentiality impact. Which other metrics must you lower to get there?

.. dropdown:: Solution

   .. doctest::

      >>> v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
      >>> csk.risk.cvss_base_score(v).base_score
      7.5
      >>> medium = csk.risk.cvss_base_score(v.replace("AC:L", "AC:H"))
      >>> medium.base_score, medium.severity
      (5.9, 'Medium')

   With integrity and availability both None, a network-reachable
   confidentiality bug still scores 7.5 (High). It drops to Medium only when
   it is also harder to exploit: high attack complexity gives 5.9, and
   requiring high privileges instead gives 4.9.

10. Cyber-insurance: how much correlation can a market bear?
------------------------------------------------------------

From :doc:`/api/gallery/risk/economics/plot_04_cyber_insurance`. Find, to two
decimal places, the largest correlation at which the market for the 200
firms still exists. What happens to it if the firms become more risk-averse?

.. dropdown:: Solution

   .. doctest::

      >>> def largest(risk_aversion):
      ...     grid = [i / 100 for i in range(21)]
      ...     return max(c for c in grid if csk.risk.cyber_insurance(
      ...         200, 0.05, c, 1.0, risk_aversion).market_exists)
      >>> largest(2.0), largest(4.0)
      (0.01, 0.1)

   With risk aversion 2 a correlation of only 0.02 already pushes the
   premium (0.155) above what firms will pay (0.139). More risk-averse firms
   will pay more for cover (0.326), so the market survives up to a
   correlation of 0.10: risk aversion is what makes insurance possible, and
   correlation is what makes it expensive.

11. FAIR: the effect of awareness training
------------------------------------------

From :doc:`/api/gallery/risk/loss/plot_02_fair`. Training cuts the most
likely vulnerability from 0.2 to 0.1 (and the maximum from 0.4 to 0.2). How
much do the mean annual loss and the chance of a million-loss year fall?

.. dropdown:: Solution

   .. doctest::

      >>> loss = (10_000, 50_000, 1_000_000)
      >>> base = csk.risk.fair_simulation((1, 4, 12), (0.05, 0.2, 0.4), loss, seed=2026)
      >>> trained = csk.risk.fair_simulation((1, 4, 12), (0.05, 0.1, 0.2), loss, seed=2026)
      >>> round(base.mean), round(trained.mean)
      (201124, 104916)
      >>> base.exceedance(1_000_000), trained.exceedance(1_000_000)
      (0.016, 0.0028)

   Halving the vulnerability roughly halves the mean loss, but it cuts the
   chance of a million-loss year by a factor of almost six: a bad year needs
   several loss events, and each of them is now less likely. The loss
   exceedance curve shows effects on the tail that a single ALE number hides.

12. ARMOR: a second patrol
--------------------------

From :doc:`/api/gallery/risk/games/plot_01_armor`. Give the airport a second
patrol. Which target is attacked now, and how much does the defender's
expected payoff improve?

.. dropdown:: Solution

   .. doctest::

      >>> T = csk.risk.TargetPayoffs
      >>> targets = [T("terminal 1", 5, -10, -5, 10), T("terminal 2", 3, -6, -3, 6),
      ...            T("cargo", 1, -2, -1, 2)]
      >>> one = csk.risk.stackelberg_security(targets, resources=1)
      >>> two = csk.risk.stackelberg_security(targets, resources=2)
      >>> {k: round(c, 3) for k, c in two.coverage.items()}
      {'terminal 1': 0.667, 'terminal 2': 0.667, 'cargo': 0.667}
      >>> two.attacked, round(one.defender_utility, 3), round(two.defender_utility, 3)
      ('terminal 1', -1.957, 0.0)

   In these payoffs each target's covered and uncovered payoffs are a fixed
   multiple of each other, so with two patrols the even coverage of 2/3
   makes the attacker's payoff zero everywhere. He is indifferent, breaks the
   tie towards terminal 1 as the strong Stackelberg equilibrium assumes, and
   the defender's expected payoff rises from -1.957 to 0.

13. Rejecting advice: a smaller audience
----------------------------------------

From :doc:`/api/gallery/risk/economics/plot_05_rejecting_advice`. The same
advice is given only to the 2 million users of one toy bank, and saves them
50 million dollars a year. How many minutes a day can it cost before it
stops being worthwhile?

.. dropdown:: Solution

   .. doctest::

      >>> bank = csk.risk.security_advice_value(2e6, 1, 14.5, 50e6)
      >>> round(bank.ratio, 2), bank.worthwhile
      (3.53, False)
      >>> round(bank.break_even_minutes, 3), round(60 * bank.break_even_minutes)
      (0.283, 17)

   Targeted at the users who carry the risk, the advice may cost each of them
   about 17 seconds a day, twenty times more than the general advice.
   Herley's point is about who pays and who benefits: advice that costs
   everyone to protect a few is rationally ignored.

14. Kill chain: where to put a detector
---------------------------------------

From :doc:`/api/gallery/risk/attack_graphs/plot_02_kill_chain`. A new
detector with probability 0.4 can watch installation, or it can be combined
with the delivery detector. Does it matter which?

.. dropdown:: Solution

   .. doctest::

      >>> detection = {"delivery": 0.6, "exploitation": 0.3, "command and control": 0.5}
      >>> install = csk.risk.kill_chain(dict(detection, installation=0.4), seed=2026)
      >>> layered = csk.risk.kill_chain(dict(detection, delivery=1 - 0.4 * 0.6), seed=2026)
      >>> round(install.analytic_success, 3), round(layered.analytic_success, 3)
      (0.084, 0.084)

   It does not: with independent detectors the attack succeeds with
   probability :math:`\prod_i (1 - d_i)`, and the product is the same
   wherever the factor 0.6 goes. In practice the phases differ in what the
   detector sees and in how much damage is done before it fires, which the
   independence assumption leaves out.

15. Bayesian attack graphs: a clean workstation
-----------------------------------------------

From :doc:`/api/gallery/risk/attack_graphs/plot_03_bayesian_attack_graph`.
The detector reports that ``ws.test`` is clean. What is the posterior risk to
the database, and why?

.. dropdown:: Solution

   .. doctest::

      >>> N = csk.risk.BAGNode
      >>> nodes = [N("shell@ws.test", "or", {"phish": 0.6, "vpn": 0.8}),
      ...          N("db.test", "and", {"shell@ws.test": 0.5})]
      >>> clean = csk.risk.bayesian_attack_graph(
      ...     nodes, {"phish": 0.3, "vpn": 0.1}, {"shell@ws.test": False})
      >>> {k: round(v, 4) for k, v in clean.posterior.items()}
      {'phish': 0.1463, 'vpn': 0.0217, 'shell@ws.test': 0.0, 'db.test': 0.0}

   The database is reachable only through the workstation shell, so a clean
   workstation makes its risk zero. The phishing and VPN attempts become less
   likely, but not impossible: an attempt can fail to give a shell.

16. Breach sizes: how much data does the test need?
---------------------------------------------------

From :doc:`/api/gallery/risk/economics/plot_06_breach_sizes`. Draw only 20
lognormal breaches. Which distribution does the test prefer, and is the
preference significant? When does the p-value drop below 0.01?

.. dropdown:: Solution

   .. doctest::

      >>> for n in (20, 30, 40):
      ...     sizes = csk.risk.synthetic_breach_sizes(n, mu=10.0, sigma=2.0, seed=2026)
      ...     fit = csk.risk.breach_size_fit(sizes, xmin=1_000.0)
      ...     print(n, fit.preferred, round(fit.p_value, 3))
      20 lognormal 0.343
      30 lognormal 0.059
      40 lognormal 0.005

   With 20 breaches the lognormal fits a little better, but a p-value of 0.34
   means the difference could be chance. About 40 breaches are needed for a
   significant answer. Edwards, Hofmeyr and Forrest had thousands; studies
   that argued from a handful of record breaches could not tell a trend from
   a heavy tail.

17. EPSS: a higher threshold
----------------------------

From :doc:`/api/gallery/risk/vulnerabilities/plot_03_epss`. Raise the EPSS
threshold from 0.1 to 0.3. How do coverage and efficiency trade against each
other?

.. dropdown:: Solution

   .. doctest::

      >>> vulns = csk.risk.synthetic_vulnerabilities(2_000, seed=2026)
      >>> for threshold in (0.1, 0.3):
      ...     result = csk.risk.epss(vulns, threshold=threshold)
      ...     print(threshold, round(result.coverage, 2), round(result.efficiency, 2))
      0.1 0.73 0.28
      0.3 0.58 0.38

   Flagging fewer vulnerabilities makes each flag more likely to be right
   (efficiency rises from 0.28 to 0.38), but more exploited ones are missed
   (coverage falls from 0.73 to 0.58). The threshold is a policy choice about
   how much patching effort a team can afford, not a property of the model.
