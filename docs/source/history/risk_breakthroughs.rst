Risk and economics: breakthroughs
=================================

.. include:: /_generated/nav/risk.rst

.. epigraph::

   "Information insecurity is at least as much due to perverse incentives."
   -- Ross Anderson, *Why Information Security is Hard: An Economic Perspective*, 2001

Cryptography asks whether an attack is possible; risk analysis asks whether
it is likely, what it would cost, and what to do first. The field began with
engineers who wanted the probability that a missile would launch by accident.
It moved to computing with auditors who wanted a yearly loss figure to set
against the price of a safeguard. Around 2000 it found its own questions:
which path an attacker takes, which bug to patch first, and why rational
people invest too little in security.

This chronology traces the ideas behind :mod:`cybersecuritykit.risk`, from
the 1961 fault tree to the 2019 exploit prediction score. Each entry states
the problem, gives the mechanism and its key equation, and links the code and
a gallery example that reproduce it. The networks are simulated ``.test``
hosts, the vulnerabilities, breaches and attack campaigns are synthetic, and
every search is small enough to run in seconds. Nothing here overlaps
blockchainkit.

.. contents:: Timeline
   :local:
   :depth: 1

1961 -- Fault-tree analysis
---------------------------

The US Air Force asked Bell Telephone Laboratories how likely it was that a
Minuteman missile would launch by accident. H. A. Watson's answer, in the
1961 *Launch Control Safety Study*, started from the undesired top event and
broke it down into the combinations of failures that could cause it: an AND
gate when every input must fail, an OR gate when any one is enough. Boeing
took the method up for the whole Minuteman system and it spread to aircraft,
nuclear plants and, later, computer systems.

The smallest sets of basic events that cause the top event are the *minimal
cut sets* :math:`C_1, \dots, C_m`. With independent basic events of
probability :math:`p_e`, the top event's probability and its rare-event
bound are

.. math::

   P(\text{top}) = P\Bigl(\bigcup_{j=1}^{m} \bigcap_{e \in C_j} e\Bigr)
   \le \sum_{j=1}^{m} \prod_{e \in C_j} p_e.

A single-event cut set is a single point of failure, and the cut sets show
where a better component pays off most.

*Implementation:* :func:`cybersecuritykit.risk.systems.fault_tree.fault_tree_analysis`
finds the cut sets with
:func:`cybersecuritykit.risk.systems.fault_tree.minimal_cut_sets` (the MOCUS
expansion of Fussell and Vesely, 1972) and computes the exact probability by
inclusion-exclusion over them. Watson's study, which predates MOCUS, worked
the Minuteman tree by hand.

*References:* H. A. Watson, *Launch Control Safety Study*, Bell Telephone
Laboratories, Murray Hill, 1961; C. A. Ericson II, "Fault tree analysis: a
history", *Proceedings of the 17th International System Safety Conference*,
1999.

.. minigallery:: ../../examples/risk/trees/plot_01_fault_tree.py

1979 -- Annualized loss expectancy (FIPS 65)
--------------------------------------------

By the 1970s US federal agencies held their records on computers and had to
decide how much to spend protecting them. Robert Courtney at IBM proposed
expressing every risk as an expected loss per year, so that threats as
different as fire and keying errors could be compared with each other and
with the cost of a safeguard. The National Bureau of Standards made this the
federal method in FIPS PUB 65, *Guideline for Automatic Data Processing Risk
Analysis*, of 1 August 1979.

A threat that destroys a fraction :math:`EF` (the exposure factor) of an
asset worth :math:`V` each time it occurs, at an annual rate of occurrence
:math:`ARO`, costs

.. math::

   SLE = V \cdot EF, \qquad ALE = \sum_{\text{threats}} SLE \cdot ARO,

and a safeguard is worth buying when it lowers the ALE by more than its
yearly cost. ALE became the standard figure of computer risk analysis.
Rare, catastrophic threats were its weakness, since their averages are hard
to estimate.

*Implementation:* :func:`cybersecuritykit.risk.systems.fips65.annual_loss_expectancy`
and :func:`cybersecuritykit.risk.systems.fips65.safeguard_value`; FIPS 65
rounded impacts and frequencies to powers of ten in a lookup table, and this
version keeps exact values.

*References:* National Bureau of Standards, *Guideline for Automatic Data
Processing Risk Analysis*, FIPS PUB 65 (1979). `DOI
<https://doi.org/10.6028/NBS.FIPS.65>`__.

.. minigallery:: ../../examples/risk/loss/plot_01_annual_loss_expectancy.py

1999 -- Attack trees
--------------------

A fault tree models failures that happen by chance; an attacker chooses.
Bruce Schneier's attack trees, published in *Dr. Dobb's Journal* in December
1999, put the attacker's goal at the root, ways to reach it as OR children,
and steps that must all succeed as AND children. Each leaf gets a value, such
as the cost of the step or whether it needs special equipment, and the values
propagate up to tell the defender what the cheapest or most likely attack is.

For costs, an OR node takes its cheapest child and an AND node the sum of its
children:

.. math::

   c(\text{OR}(t_1, \dots, t_k)) = \min_i c(t_i), \qquad
   c(\text{AND}(t_1, \dots, t_k)) = \sum_i c(t_i).

Defending against an attack only helps if that attack was the cheapest one;
the tree shows what the attacker will do next.

*Implementation:* :func:`cybersecuritykit.risk.systems.attack_tree.cheapest_attack`
enumerates every minimal attack (an attack scenario) and takes the cheapest,
so a step shared by two branches is paid for once, where Schneier's bottom-up
propagation would count it twice.

*References:* B. Schneier, "Attack trees", *Dr. Dobb's Journal* 24(12),
December 1999.

.. minigallery:: ../../examples/risk/trees/plot_02_attack_trees.py

2000 -- Windows of vulnerability
--------------------------------

Vendors and administrators assumed that once a patch was released the danger
was over. William Arbaugh, William Fithen and John McHugh tested that
assumption on CERT/CC incident reports. They traced each vulnerability
through a life cycle of birth, discovery, disclosure, patch release and the
release of an attack script. Most intrusions came after the patch was out,
and they rose sharply only once the attack was scripted, because so many
hosts never patched.

In the teaching model unpatched hosts decay exponentially from the patch day
:math:`t_p`, and intrusions arrive at a low expert rate :math:`\lambda_e`
until the script day :math:`t_s`, then at a script-kiddie rate
:math:`\lambda_s`:

.. math::

   U(t) = N e^{-r (t - t_p)^+}, \qquad
   \mathbb{E}[\text{intrusions on day } t] =
   U(t) \cdot \begin{cases} \lambda_e, & t < t_s, \\ \lambda_s, & t \ge t_s. \end{cases}

The paper made patching speed, rather than patch availability, the measure of
exposure.

*Implementation:* :func:`cybersecuritykit.risk.systems.vulnerability_window.vulnerability_window`
draws seeded Poisson intrusions on simulated hosts; the paper's curves come
from real incident counts, and the exponential patch decay is the teaching
model's assumption.

*References:* W. A. Arbaugh, W. L. Fithen and J. McHugh, "Windows of
vulnerability: a case study analysis", *IEEE Computer* 33(12), 52–59
(2000). `DOI <https://doi.org/10.1109/2.889093>`__.

.. minigallery:: ../../examples/risk/vulnerabilities/plot_01_windows_of_vulnerability.py

2002 -- Attack graphs by model checking
---------------------------------------

Attack trees were drawn by hand, one goal at a time. Oleg Sheyner, Joshua
Haines, Somesh Jha, Richard Lippmann and Jeannette Wing generated them
automatically. Each exploit on a network is a rule with preconditions (the
attacker has user access on one host) and postconditions (now root on
another); a model checker searches every state the attacker can reach and
returns every path to the goal.

If removing a set of exploits :math:`M` leaves the goal unreachable, it is a
*critical set*, and the minimal ones are the cheapest fixes:

.. math::

   M \text{ critical} \iff
   \text{goal} \notin \operatorname{reach}(S_0, \mathcal{E} \setminus M).

The paper turned network hardening into a computation, and attack graphs
became a standard tool of security analysis.

*Implementation:* :func:`cybersecuritykit.risk.systems.attack_graph.attack_graph`
explores fact sets breadth first, assuming the attacker never loses access
(Ammann et al.'s monotonicity), and
:func:`cybersecuritykit.risk.systems.attack_graph.minimal_critical_sets`
searches small sets by brute force; the paper used the NuSMV model checker and
approximation algorithms on larger networks.

*References:* O. Sheyner, J. Haines, S. Jha, R. Lippmann and J. M. Wing,
"Automated generation and analysis of attack graphs", *IEEE Symposium on
Security and Privacy*, 273–284 (2002). `DOI
<https://doi.org/10.1109/SECPRI.2002.1004377>`__.

.. minigallery:: ../../examples/risk/attack_graphs/plot_01_attack_graphs.py

2002 -- The Gordon-Loeb investment model
----------------------------------------

How much should a firm spend on security? Lawrence Gordon and Martin Loeb
modelled an information set facing a potential loss :math:`L` with
vulnerability :math:`v`, the probability of a breach without new investment.
Spending :math:`z` lowers the breach probability to :math:`S(z, v)`, and the
firm chooses :math:`z` to maximize its expected net benefit. For their two
classes of breach functions

.. math::

   S_I = \frac{v}{(\alpha z + 1)^\beta}, \qquad S_{II} = v^{\alpha z + 1},
   \qquad z^* = \arg\max_z \bigl(v - S(z, v)\bigr) L - z < \frac{vL}{e}.

A firm should spend at most about 37% of its expected loss, and the most
vulnerable information is not always the best place to spend it. The model
remains the starting point of the security investment literature.

*Implementation:* :func:`cybersecuritykit.risk.systems.gordon_loeb.gordon_loeb`
uses the closed-form optimum for class I and the root of the first-order
condition for class II, and
:func:`cybersecuritykit.risk.systems.gordon_loeb.breach_probability` evaluates
:math:`S`; the paper's result holds for any function in each class, and only
these two forms are coded.

*References:* L. A. Gordon and M. P. Loeb, "The economics of information
security investment", *ACM Transactions on Information and System Security*
5(4), 438–457 (2002). `DOI <https://doi.org/10.1145/581271.581274>`__.

.. minigallery:: ../../examples/risk/economics/plot_01_gordon_loeb.py

2003 -- Interdependent security
-------------------------------

Pan Am Flight 103 was destroyed in 1988 by a bomb in a suitcase loaded in
Malta and transferred twice, so the airline that carried it had not screened
it. Howard Kunreuther and Geoffrey Heal saw the same structure in computer
security and other risks: one agent's protection is worth less when its
neighbours do not protect, because their failure reaches it anyway.

With two agents, each facing a direct loss :math:`L` with probability
:math:`p` and catching the other's failure with probability :math:`q`, an
agent invests at cost :math:`c` in equilibrium when

.. math::

   \text{invest is an equilibrium} \iff c \le pL, \qquad
   \text{not investing is an equilibrium} \iff c \ge p(1 - q)L.

Between the two thresholds both are equilibria, and the agents can be stuck
in the one where nobody invests, although investing is better for both. A
regulator or a tipping coalition can move them to the good one.

*Implementation:* :func:`cybersecuritykit.risk.systems.interdependent.interdependent_security`
computes the two-agent payoff matrix, the pure equilibria and the social
optimum; the paper also treats :math:`n` agents and tipping, which are left
out.

*References:* H. Kunreuther and G. Heal, "Interdependent security", *Journal
of Risk and Uncertainty* 26(2/3), 231–249 (2003). `DOI
<https://doi.org/10.1023/A:1024119208153>`__.

.. minigallery:: ../../examples/risk/economics/plot_02_interdependent_security.py

2004 -- System reliability and free riding
------------------------------------------

Ross Anderson argued in 2001 that security fails as often for economic
reasons as for technical ones: the people who could protect a system are
often not those who suffer when it fails. Hal Varian made this precise. A
system's security depends on its users' efforts :math:`x_i` through one of
Jack Hirshleifer's three technologies, and each user weighs his own value
:math:`v_i` against his cost :math:`c_i`:

.. math::

   X = \sum_i x_i \ (\text{total effort}), \quad
   X = \min_i x_i \ (\text{weakest link}), \quad
   X = \max_i x_i \ (\text{best shot}), \qquad
   u_i = v_i P(X) - c_i x_i.

Under total effort and best shot only the user with the highest benefit-cost
ratio works, and everyone else free rides. Under the weakest link everybody
contributes the same amount, and that amount is set by the least motivated
user. In each case the equilibrium falls short of the social optimum. The
paper, with Anderson's, founded the economics of information security as a
field.

*Implementation:* :func:`cybersecuritykit.risk.systems.free_riding.free_riding`
uses :math:`P(X) = 1 - e^{-X}`, for which the Nash and optimal efforts have
closed forms; Varian's results hold for a general increasing concave
:math:`P`.

*References:* H. R. Varian, "System reliability and free riding", in
*Economics of Information Security*, Springer, 1–15 (2004). `DOI
<https://doi.org/10.1007/1-4020-8090-5_1>`__; R. Anderson, "Why information
security is hard: an economic perspective", *17th Annual Computer Security
Applications Conference* (2001).

.. minigallery:: ../../examples/risk/economics/plot_03_free_riding.py

2005 -- The Common Vulnerability Scoring System
-----------------------------------------------

Every vendor rated its own bugs on its own scale, so administrators could not
compare them. The US National Infrastructure Advisory Council commissioned a
common score in 2004, and FIRST took over its maintenance in 2005. CVSS
combines how a vulnerability is exploited with what it breaks. In version
3.1, with exploitability metrics for attack vector, attack complexity,
privileges required and user interaction, and impact metrics for
confidentiality, integrity and availability, an unchanged-scope score is

.. math::

   \text{ISS} = 1 - (1 - C)(1 - I)(1 - A), \qquad
   \text{Impact} = 6.42\,\text{ISS}, \qquad
   \text{Expl.} = 8.22\, AV \cdot AC \cdot PR \cdot UI,

and the base score is
:math:`\lceil \min(\text{Impact} + \text{Expl.}, 10) \rceil_{0.1}`, zero
when the impact is zero. CVSS became the standard severity figure, and
patching by its score became common practice. The 2019 EPSS entry below
shows how poorly that predicts which bugs are exploited.

*Implementation:* :func:`cybersecuritykit.risk.systems.cvss.cvss_base_score`
implements the v3.1 base equations exactly, including the scope-changed
impact and :func:`cybersecuritykit.risk.systems.cvss.cvss_roundup`; the
temporal and environmental metrics and v4.0 are left out.

*References:* M. Schiffman et al., *Common Vulnerability Scoring System*,
National Infrastructure Advisory Council (2004); FIRST, *Common Vulnerability
Scoring System v3.1: Specification Document* (2019).

.. minigallery:: ../../examples/risk/vulnerabilities/plot_02_cvss.py

2005 -- Cyber-insurance and correlated risk
-------------------------------------------

If firms bought insurance against breaches, the insurers would price
security and reward good practice. Rainer Böhme asked why that market stayed
so small. Insurance works when claims are independent, so that the law of
large numbers makes the insurer's total predictable. But a software
monoculture means one worm hits many policyholders in the same year. With a
correlation :math:`\rho` between firms, the number of claims :math:`K` among
:math:`n` firms is beta-binomial:

.. math::

   K \sim \operatorname{BetaBin}\Bigl(n, \ p \tfrac{1 - \rho}{\rho}, \
   (1 - p) \tfrac{1 - \rho}{\rho}\Bigr), \qquad
   \operatorname{Var}(K) = np(1 - p)\bigl(1 + (n - 1)\rho\bigr).

The fat right tail forces the insurer to charge for the bad years. Once that
premium exceeds what risk-averse firms will pay for cover, the market does
not exist. Diversity of software, Böhme concluded, is a precondition of
insurance.

*Implementation:* :func:`cybersecuritykit.risk.systems.insurance.cyber_insurance`
sets the premium so that it covers the claims in all but a fraction
:math:`\epsilon` of years and compares it with the willingness to pay of a
firm with exponential (CARA) utility; Böhme's paper and the 2010 Böhme and
Schwartz framework model the insurer's capital and the firms' utilities in
more detail.

*References:* R. Böhme, "Cyber-insurance revisited", *Workshop on the
Economics of Information Security* (WEIS), Cambridge MA (2005); R. Böhme and
G. Schwartz, "Modeling cyber-insurance: towards a unifying framework", WEIS
(2010).

.. minigallery:: ../../examples/risk/economics/plot_04_cyber_insurance.py

2006 -- FAIR quantitative risk
------------------------------

ALE gave a single number from single guesses. Jack Jones's Factor Analysis of
Information Risk replaced the guesses with ranges and the number with a
distribution. Risk is decomposed into the loss event frequency, the threat
event frequency times the vulnerability (the chance that a threat event
becomes a loss), and the loss magnitude per event. Each factor is estimated
as a minimum, most likely and maximum value, and Monte Carlo simulation
combines them into a distribution of annual loss:

.. math::

   N \sim \operatorname{Poisson}(\text{TEF} \cdot \text{Vuln}), \qquad
   \text{annual loss} = \sum_{k=1}^{N} \text{LM}_k.

The loss exceedance curve, :math:`P(\text{annual loss} > x)`, shows the tail
that an ALE hides. FAIR became The Open Group's risk analysis standard
(O-RA and O-RT).

*Implementation:* :func:`cybersecuritykit.risk.systems.fair.fair_simulation`
draws each estimate from a PERT distribution with a fixed seed; the
sub-factors of vulnerability (threat capability against resistance strength)
and the split into primary and secondary loss are left out.

*References:* J. A. Jones, *An Introduction to Factor Analysis of Information
Risk (FAIR)*, Risk Management Insight (2006).

.. minigallery:: ../../examples/risk/loss/plot_02_fair.py

2008 -- Stackelberg security games and ARMOR
--------------------------------------------

A guard schedule that never changes can be learned and avoided; one that is
randomized evenly wastes guards on unimportant targets. Milind Tambe's group
at the University of Southern California modelled airport security as a
Stackelberg game: the defender commits to a randomized coverage :math:`c_t`
of each target, and the attacker observes it and attacks his best target.
From August 2007 their ARMOR system scheduled the checkpoints and canine
patrols of Los Angeles International Airport. With covered and uncovered
payoffs :math:`U^c, U^u` for each side, the strong Stackelberg equilibrium
solves

.. math::

   \max_{c,\ t^*} \ c_{t^*} U_d^c(t^*) + (1 - c_{t^*}) U_d^u(t^*)
   \ \ \text{s.t.} \ \ t^* \in \arg\max_t \ c_t U_a^c(t) + (1 - c_t) U_a^u(t),
   \ \ \sum_t c_t \le R.

ARMOR was the first deployed security game. Its successors scheduled the US
Federal Air Marshals, the Coast Guard and wildlife patrols.

*Implementation:* :func:`cybersecuritykit.risk.systems.stackelberg.stackelberg_security`
solves the single-attacker-type game by the multiple-LPs idea of Conitzer and
Sandholm (2006), with bisection in place of a linear program; ARMOR's DOBSS
solver handles several attacker types and schedules over many targets.

*References:* J. Pita, M. Jain, J. Marecki, F. Ordóñez, C. Portway, M. Tambe,
C. Western, P. Paruchuri and S. Kraus, "Deployed ARMOR protection: the
application of a game theoretic model for security at the Los Angeles
International Airport", *Proceedings of AAMAS 2008, industry track*,
125–132 (2008).

.. minigallery:: ../../examples/risk/games/plot_01_armor.py

2009 -- The rational rejection of security advice
-------------------------------------------------

Users ignore advice about passwords, phishing URLs and certificate warnings,
and security experts blamed them for it. Cormac Herley did the arithmetic.
Advice costs every user a little time every day, while the losses it prevents
fall on few users, and often on banks rather than users. Valuing time at
twice the US minimum wage, :math:`w = 14.50` dollars an hour, a piece of
advice that costs :math:`m` minutes a day from :math:`N` users costs

.. math::

   \text{cost} = N \cdot 365 \cdot \frac{m}{60} \cdot w, \qquad
   N = 1.8 \times 10^{8},\ m = 1 \ \Rightarrow\ \text{cost} \approx 1.6 \times 10^{10}
   \text{ dollars a year},

far more than the direct losses most advice prevents. Rejecting it is then
the rational choice. The paper shifted usable-security research from
blaming users to pricing their time.

*Implementation:* :func:`cybersecuritykit.risk.systems.herley.security_advice_value`
computes the cost, the ratio to the losses avoided and the break-even time;
Herley's paper also weighs the indirect costs and who bears the losses, which
the function leaves to its inputs.

*References:* C. Herley, "So long, and no thanks for the externalities: the
rational rejection of security advice by users", *New Security Paradigms
Workshop*, 133–144 (2009). `DOI <https://doi.org/10.1145/1719030.1719050>`__.

.. minigallery:: ../../examples/risk/economics/plot_05_rejecting_advice.py

2011 -- The intrusion kill chain
--------------------------------

Defenders responded to each intrusion as it was found, after the damage was
done. Eric Hutchins, Michael Cloppert and Rohan Amin of Lockheed Martin
described a persistent intrusion as a chain of seven phases: reconnaissance,
weaponization, delivery, exploitation, installation, command and control,
and actions on objectives. An attacker must complete every phase, and a
defender who breaks any one of them stops the attack. With independent
detection probabilities :math:`d_i`, the attack succeeds with probability

.. math::

   P(\text{success}) = \prod_{i=1}^{7} (1 - d_i).

The paper moved defence from responding to individual alerts to analysing
whole campaigns, with detections at every phase. The term became the
industry's standard vocabulary.

*Implementation:* :func:`cybersecuritykit.risk.systems.kill_chain.kill_chain`
simulates seeded attempts against a detection probability per phase and
reports where they are stopped; the paper's courses-of-action matrix and its
campaign analysis are out of scope.

*References:* E. M. Hutchins, M. J. Cloppert and R. M. Amin,
"Intelligence-driven computer network defense informed by analysis of
adversary campaigns and intrusion kill chains", *6th International Conference
on Information Warfare and Security* (2011).

.. minigallery:: ../../examples/risk/attack_graphs/plot_02_kill_chain.py

2012 -- Bayesian attack graphs
------------------------------

Attack graphs say what an attacker can reach, not how likely it is, and they
do not change when an intrusion detector raises an alarm. Nayot
Poolsappasit, Rinku Dewri and Indrajit Ray turned the attack graph into a
Bayesian network. Each node is an attacker state with a probability. An AND
node needs every parent state and its exploit to succeed, and an OR node
needs any one of them:

.. math::

   P(s \mid \text{pa}) = \prod_{j} p_j \ (\text{AND}), \qquad
   P(s \mid \text{pa}) = 1 - \prod_{j \in \text{pa true}} (1 - p_j) \ (\text{OR}).

The defender gets the unconditional risk of every state. When some states
are observed, Bayes' rule gives the posterior risk of all the others, which
says where the attacker probably came from and where he will go next.

*Implementation:* :func:`cybersecuritykit.risk.systems.bayesian_attack_graph.bayesian_attack_graph`
does exact inference by enumerating the joint states, which limits graphs to
a few nodes; the paper's cost-benefit optimization of controls by a genetic
algorithm is left out.

*References:* N. Poolsappasit, R. Dewri and I. Ray, "Dynamic security risk
management using Bayesian attack graphs", *IEEE Transactions on Dependable
and Secure Computing* 9(1), 61–74 (2012). `DOI
<https://doi.org/10.1109/TDSC.2011.34>`__.

.. minigallery:: ../../examples/risk/attack_graphs/plot_03_bayesian_attack_graph.py

2016 -- Heavy-tailed breach sizes
---------------------------------

Every record-breaking data breach brought headlines that breaches were
getting worse. Benjamin Edwards, Steven Hofmeyr and Stephanie Forrest fitted
ten years of reported breaches from the Privacy Rights Clearinghouse. Breach
sizes followed a lognormal distribution rather than a power law, and once
the heavy tail was accounted for, neither size nor frequency had grown. The
two candidates are compared by the log-likelihood ratio of Clauset, Shalizi
and Newman, whose sign picks the better fit and whose normalized size gives
Vuong's p-value:

.. math::

   \mathcal{R} = \sum_{i=1}^{n} \ln \frac{f_{\text{LN}}(x_i)}{f_{\text{PL}}(x_i)}, \qquad
   p = \operatorname{erfc}\Bigl(\frac{|\mathcal{R}|}{\sqrt{2n}\,\sigma}\Bigr).

A few huge breaches are what heavy-tailed data looks like, and a trend has to
be shown against that baseline. The paper made that baseline standard in
breach statistics.

*Implementation:* :func:`cybersecuritykit.risk.systems.breach_sizes.breach_size_fit`
fits both distributions by maximum likelihood above a fixed :math:`x_{\min}`
and runs the test; the sizes come from
:func:`cybersecuritykit.risk.systems.breach_sizes.synthetic_breach_sizes`,
not from the Privacy Rights Clearinghouse records, and the paper's time-trend
models are left out.

*References:* B. Edwards, S. Hofmeyr and S. Forrest, "Hype and heavy tails: a
closer look at data breaches", *Journal of Cybersecurity* 2(1), 3–14 (2016).
`DOI <https://doi.org/10.1093/cybsec/tyw003>`__.

.. minigallery:: ../../examples/risk/economics/plot_06_breach_sizes.py

2019 -- The Exploit Prediction Scoring System
---------------------------------------------

Thousands of vulnerabilities are published each year and only a few percent
are exploited, so a team that patches everything with a high CVSS score
spends most of its effort on bugs nobody attacks. Jay Jacobs, Sasha
Romanosky, Idris Adjerid and Wade Baker, presenting at WEIS and Black Hat in
2019, predicted exploitation directly. A logistic regression on features such
as public exploit code and the vendor gives each vulnerability a probability
of exploitation in the wild:

.. math::

   P(\text{exploited} \mid x) = \frac{1}{1 + e^{-(w \cdot x + b)}}, \qquad
   \text{coverage} = \frac{TP}{TP + FN}, \quad \text{efficiency} = \frac{TP}{TP + FP}.

Against CVSS at any threshold, EPSS covered more of the exploited bugs with
fewer patches. FIRST adopted it in 2021 and it is now published daily for
every CVE.

*Implementation:* :func:`cybersecuritykit.risk.systems.epss.epss` fits the
logistic model by gradient descent and
:func:`cybersecuritykit.risk.systems.epss.coverage_efficiency` scores it;
the features and outcomes come from
:func:`cybersecuritykit.risk.systems.epss.synthetic_vulnerabilities`, a
hidden logistic model in which CVSS is only weakly predictive, where later
EPSS versions use gradient-boosted trees on real exploitation data.

*References:* J. Jacobs, S. Romanosky, I. Adjerid and W. Baker, "Improving
vulnerability remediation through better exploit prediction", *Journal of
Cybersecurity* 6(1) (2020). `DOI <https://doi.org/10.1093/cybsec/tyaa015>`__;
J. Jacobs et al., "Exploit Prediction Scoring System (EPSS)", *Digital
Threats: Research and Practice* 2(3), 1–17 (2021). `DOI
<https://doi.org/10.1145/3436242>`__.

.. minigallery:: ../../examples/risk/vulnerabilities/plot_03_epss.py
