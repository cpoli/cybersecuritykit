Intrusion detection: breakthroughs
==================================

.. include:: /_generated/nav/detection.rst

.. epigraph::

   "Without hoping to know whether each separate hypothesis is true or
   false, we may search for rules to govern our behaviour with regard to
   them, in following which we insure that, in the long run of experience,
   we shall not be too often wrong."
   -- Jerzy Neyman and Egon Pearson, *On the problem of the most efficient
   tests of statistical hypotheses*, 1933

An intrusion detector is a statistical test run on a stream of evidence:
audit records, system calls, packets, connections, alerts. It can look for
what is known to be bad, a *signature*, or for what departs from what is
known to be good, an *anomaly*. Either way it makes two kinds of error, and
the history of the field is a history of learning which error matters.
Signature engines learned to match thousands of patterns at line rate and
then found that attackers could re-encode their payloads, or split them so
the monitor and the host disagreed on what was sent. Anomaly detectors
learned to model users, programs and networks, and then found that rare
attacks drown in false alarms, and that benchmark data can reward a
detector for learning the benchmark.

This chronology traces the ideas behind :mod:`cybersecuritykit.detection`,
from the receiver operating characteristic of 1954 to Sommer and Paxson's
closed-world critique of 2010. Everything runs on synthetic data: audit
trails of invented users, system-call traces of a toy daemon, and packet
traces from the generators of :mod:`cybersecuritykit.network.systems.traffic`,
with hosts in the RFC 5737 documentation blocks and names under ``.test``.
Each entry states the problem, gives the mechanism and its key equation, and
links the code and a gallery example that reproduce it. Honeypots that trap
cryptocurrency thieves are taught in blockchainkit and only cross-linked
here.

.. contents:: Timeline
   :local:
   :depth: 1

1954 -- The receiver operating characteristic
---------------------------------------------

A radar operator watching a noisy screen must decide, blip by blip, whether
a target is there. Wesley Peterson, Theodore Birdsall and William Fox, at
the University of Michigan, treated the decision as a Neyman-Pearson test:
fix the probability of a false alarm and maximize the probability of
detection. Every threshold on the likelihood ratio gives one pair of rates,
and plotting all of them gives the *receiver operating characteristic*
(ROC), the curve that describes a detector independently of where its
threshold is set. When benign and attack scores are normal with unit
variance and means :math:`d'` apart, the curve and its area have closed
forms:

.. math::

   \mathrm{TPR} = \Phi\bigl(d' + \Phi^{-1}(\mathrm{FPR})\bigr), \qquad
   \mathrm{AUC} = \Phi\bigl(d'/\sqrt{2}\bigr).

The area is the probability that a random attack outscores a random benign
event, and an intrusion detector inherits the whole framework: a
false-alarm budget, a threshold that meets it, and the detection rate that
follows.

*Implementation:* :func:`cybersecuritykit.detection.systems.roc.roc_curve`
sweeps the threshold over a list of scores,
:func:`cybersecuritykit.detection.systems.roc.binormal_roc` traces the
equal-variance normal model,
:func:`cybersecuritykit.detection.systems.roc.neyman_pearson_threshold`
picks the empirical threshold for a false-alarm budget, and
:func:`cybersecuritykit.detection.systems.roc.confusion` counts the four
outcomes; scores are given, not derived from a likelihood ratio.

*References:* W. W. Peterson, T. G. Birdsall and W. C. Fox, "The theory of
signal detectability", *Transactions of the IRE Professional Group on
Information Theory* 4(4), 171–212 (1954). J. Neyman and E. S. Pearson, "On
the problem of the most efficient tests of statistical hypotheses",
*Philosophical Transactions of the Royal Society A* 231, 289–337 (1933).

.. minigallery:: ../../examples/detection/statistics/plot_01_roc_curves.py

1975 -- Aho and Corasick's multi-pattern automaton
--------------------------------------------------

Alfred Aho and Margaret Corasick, at Bell Labs, were asked to speed up a
bibliographic search that looked for many keywords in a long text. Searching
for each keyword in turn reads the text once per keyword. They built all the
keywords into one trie, a *goto* function, and added a *failure* function
that sends the machine, on a mismatch, to the state for the longest proper
suffix of what it has read that is still a prefix of some keyword, plus an
*output* function listing the keywords that end at each state. The machine
then reads every byte once, whatever the number of keywords, and became the
core of every signature engine that followed, Snort's included:

.. math::

   \text{work} = O(n + m + z),

for a text of :math:`n` bytes, keywords of total length :math:`m` and
:math:`z` reported matches, against :math:`O(kn)` for :math:`k` naive scans.

*Implementation:* :func:`cybersecuritykit.detection.systems.matching.aho_corasick`
builds the goto, failure and output functions and
:func:`cybersecuritykit.detection.systems.matching.aho_corasick_search` runs
the machine and counts its transitions, which
:func:`cybersecuritykit.detection.systems.matching.naive_search` gives a
baseline for; the automaton is a dictionary per state, not the packed
tables of a production engine.

*References:* A. V. Aho and M. J. Corasick, "Efficient string matching: an
aid to bibliographic search", *Communications of the ACM* 18(6), 333–340
(1975).

.. minigallery:: ../../examples/detection/signatures/plot_01_aho_corasick.py

1977 -- Boyer and Moore's right-to-left search
----------------------------------------------

Robert Boyer and J Strother Moore noticed that comparing a pattern against
the text from its *last* character lets a mismatch rule out many alignments
at once. If the text byte under the end of the pattern does not occur in the
pattern at all, the pattern can jump its whole length. Two tables give the
shift: the *bad-character* rule aligns the mismatched text byte with its
rightmost occurrence in the pattern, and the *good-suffix* rule aligns the
suffix already matched with its next occurrence. The longer the pattern, the
fewer bytes are read, so for a pattern of length :math:`m` over a large
alphabet,

.. math::

   \text{bytes examined} \approx \frac{n}{m}, \qquad
   \text{shift} = \max\bigl(\text{bad}(c, j),\ \text{good}(j)\bigr).

Snort 1.x searched every rule's content string this way.

*Implementation:* :func:`cybersecuritykit.detection.systems.matching.boyer_moore`
combines :func:`cybersecuritykit.detection.systems.matching.bad_character_table`
and :func:`cybersecuritykit.detection.systems.matching.good_suffix_table` and
counts the bytes it compares; it searches one pattern, with no
Horspool or Galil refinements.

*References:* R. S. Boyer and J S. Moore, "A fast string searching
algorithm", *Communications of the ACM* 20(10), 762–772 (1977).

.. minigallery:: ../../examples/detection/signatures/plot_02_boyer_moore.py

1987 -- Denning's intrusion-detection model
-------------------------------------------

James Anderson's 1980 report for the US Air Force had suggested that audit
trails could expose a *masquerader*, an outsider using a legitimate account,
by departures from the account's normal use. Dorothy Denning, at SRI
International, turned the suggestion into a general model: subjects,
objects, audit records, and statistical *profiles* of each subject's
metrics, such as login hour, CPU time and files opened, with rules that flag
observations outside the profile. Her simplest model, mean and standard
deviation, needs no assumption about the distribution, because Chebyshev's
inequality bounds how often a normal observation is flagged:

.. math::

   \text{abnormal} \iff |x - \bar{x}| > d\,s, \qquad
   \Pr\bigl[|X - \mu| > d\,\sigma\bigr] \le \frac{1}{d^2}.

The model became SRI's IDES and NIDES, and the starting point for anomaly
detection as a field.

*Implementation:* :func:`cybersecuritykit.detection.systems.audit.audit_log`
writes a synthetic audit trail of users with habits and masqueraders who
break them, and :func:`cybersecuritykit.detection.systems.audit.denning_model`
fits a mean and standard deviation per user and metric and flags sessions
outside :math:`d` deviations; there is no aging of profiles and none of
IDES's multivariate or Markov models.

*References:* D. E. Denning, "An intrusion-detection model", *IEEE
Transactions on Software Engineering* SE-13(2), 222–232 (1987).
J. P. Anderson, *Computer Security Threat Monitoring and Surveillance*,
James P. Anderson Co. (1980).

.. minigallery:: ../../examples/detection/anomaly/plot_01_denning.py

1988 -- Stoll's honeypot
------------------------

In 1986 Clifford Stoll, an astronomer turned system manager at Lawrence
Berkeley Laboratory, traced a 75-cent accounting error to an intruder who
used the laboratory as a stepping stone into military networks. Tracing the
calls back to West Germany needed him to stay connected for hours, so Stoll
and his colleagues invented a project, SDInet, and filled an account with
its bogus files. No legitimate user had a reason to read them, so every read
was the intruder, and the bait held him long enough for the trace. A decoy
has no legitimate traffic, so its false-alarm rate is zero by construction,
whatever it costs in missed attacks:

.. math::

   \Pr[\text{alarm} \mid \text{benign}] = 0, \qquad
   \Pr[\text{alarm} \mid \text{attack}] = \Pr[\text{attacker touches a decoy}].

The idea grew into honeypots and honeynets, and into the honey tokens that
trap thieves of cryptocurrency keys, which blockchainkit covers in
`Torres et al.: honeypots that trap would-be thieves
<https://cpoli.github.io/blockchainkit/history/fraud_breakthroughs.html#torres-et-al-honeypots-that-trap-would-be-thieves>`__.

*Implementation:* :func:`cybersecuritykit.detection.systems.honeypot.honeypot`
watches a traffic trace for packets to decoy addresses and reports each
source's first contact; the decoys are unused documentation addresses, not
emulated services.

*References:* C. Stoll, "Stalking the wily hacker", *Communications of the
ACM* 31(5), 484–497 (1988). C. Stoll, *The Cuckoo's Egg*, Doubleday (1989).

.. minigallery:: ../../examples/detection/monitoring/plot_01_stoll_honeypot.py

1996 -- Forrest's sense of self
-------------------------------

Stephanie Forrest, Steven Hofmeyr, Anil Somayaji and Thomas Longstaff, at
the University of New Mexico, borrowed an idea from immunology: a system
defends itself by knowing what *self* looks like. For a privileged Unix
program such as ``sendmail`` or ``lpr``, self is the set of short sequences
of system calls it makes in normal use, which turned out to be small and
stable. An exploit makes the program do something it was not written to do,
and so produces sequences that were never seen. The 1996 paper stored, for
each call, the calls that followed it at each offset up to a window length
:math:`k` (*lookahead pairs*); later work stored whole windows. A trace's
anomaly is the fraction of its windows that the database lacks:

.. math::

   \text{mismatch}(T) = \frac{\bigl|\{w \in W_k(T) : w \notin D\}\bigr|}{|W_k(T)|}.

*Implementation:* :func:`cybersecuritykit.detection.systems.syscalls.syscall_trace`
produces traces of a toy request-serving daemon, with an exploited run that
turns one request into a privilege change and a shell;
:func:`cybersecuritykit.detection.systems.syscalls.ngram_model` builds the
``"pairs"`` or ``"sequences"`` database and
:func:`cybersecuritykit.detection.systems.syscalls.ngram_score` scores a
trace. The daemon has a few code paths, not a real program's thousands.

*References:* S. Forrest, S. A. Hofmeyr, A. Somayaji and T. A. Longstaff,
"A sense of self for Unix processes", *IEEE Symposium on Security and
Privacy* (1996), 120–128. S. A. Hofmeyr, S. Forrest and A. Somayaji,
"Intrusion detection using sequences of system calls", *Journal of Computer
Security* 6(3), 151–180 (1998).

.. minigallery:: ../../examples/detection/anomaly/plot_02_forrest_ngrams.py

1998 -- Ptacek and Newsham's insertion and evasion
--------------------------------------------------

Thomas Ptacek and Timothy Newsham, at Secure Networks, asked what a network
monitor actually knows. It sees packets on the wire, and has to guess what
each end host will make of them: whether a packet with a bad checksum or a
short TTL arrives, and which copy of an overlapping TCP segment a stack
keeps. Wherever the guess can be wrong, an attacker can *insert* bytes the
monitor accepts and the host drops, or *evade* the monitor with bytes the
host accepts and the monitor drops. They tested four commercial monitors and
found all of them open to such attacks. Overlapping segments are the
cleanest case: one stack keeps the first copy of each byte, another the
last, and a decoy turns the attack into two different streams.

.. math::

   \text{evaded} = \text{delivered} \land \lnot\,\text{detected}, \qquad
   \text{evasion possible} \iff \pi_\text{monitor} \ne \pi_\text{host}.

Handley, Paxson and Kreibich's 2001 *traffic normalizer* removed the
ambiguity by rewriting the stream in the network, so every receiver sees the
same bytes.

*Implementation:* :func:`cybersecuritykit.detection.systems.reassembly.reassemble`
rebuilds a stream under the ``"first"`` or ``"last"`` overlap policy and
:func:`cybersecuritykit.detection.systems.reassembly.overlap_evasion` sends a
toy signature with a decoy segment past a monitor and host with given
policies, optionally through a normalizer; only overlaps are modelled, not
TTL or checksum tricks.

*References:* T. H. Ptacek and T. N. Newsham, "Insertion, evasion, and
denial of service: eluding network intrusion detection", Secure Networks,
Inc. technical report (January 1998). M. Handley, V. Paxson and C.
Kreibich, "Network intrusion detection: evasion, traffic normalization, and
end-to-end protocol semantics", *10th USENIX Security Symposium* (2001).

.. minigallery:: ../../examples/detection/monitoring/plot_03_ptacek_newsham_evasion.py

1998 -- Paxson's Bro: events and policy
---------------------------------------

Vern Paxson, at Lawrence Berkeley National Laboratory, built a monitor for a
busy research network that had to keep up with the traffic, never drop
packets silently, and let the operators change what counted as suspicious.
Bro split the work in two. An *event engine* reduced packets to
protocol-level events, a connection attempted, rejected or established, an
HTTP request made, and a *policy script* in a purpose-built language reacted
to events and raised *notices*. The classic policy counts, for each source,
the distinct addresses and ports it failed to reach, and reports a scan when
the count crosses a threshold:

.. math::

   \text{PortScan}(s) \iff
   \bigl|\{(h, p) : \text{rejected}(s \to h{:}p)\}\bigr| \ge N.

Bro was renamed Zeek in 2018 and its connection log became a standard
format for network data.

*Implementation:* :func:`cybersecuritykit.detection.systems.bro.bro` turns a
traffic trace into the events of
:data:`~cybersecuritykit.detection.systems.bro.BRO_EVENTS` and runs a fixed
scan and hot-URI policy over them, using the connection states of
:func:`cybersecuritykit.detection.systems.flows.flows`; the policy is Python,
not a scripting language.

*References:* V. Paxson, "Bro: a system for detecting network intruders in
real-time", *7th USENIX Security Symposium* (1998); *Computer Networks*
31(23–24), 2435–2463 (1999).

.. minigallery:: ../../examples/detection/monitoring/plot_02_bro_events.py

1999 -- Roesch's Snort rules
----------------------------

Martin Roesch wrote Snort as a "lightweight" network intrusion detector: a
small program that one administrator could run on a spare machine, with
signatures written as one-line rules anyone could read and share. A rule's
header names an action, a protocol, two endpoints and a direction, and
options in parentheses give a message, flags and the content that must occur
in the payload. Snort checks the header first, which is cheap, and searches
the payload only for the rules whose header matched:

.. math::

   \text{alert}(r, p) \iff \text{header}_r(p) \land
   \bigwedge_{c \in \text{content}_r} c \sqsubseteq \text{payload}(p).

Its open rule sets made it the most widely deployed intrusion detector of
the following decade.

*Implementation:* :func:`cybersecuritykit.detection.systems.snort.parse_rule`
reads a subset of the rule language (``alert``, the protocols of
:data:`~cybersecuritykit.detection.systems.snort.RULE_PROTOCOLS`, ``msg``,
``content``, ``flags``, ``sid``),
:func:`cybersecuritykit.detection.systems.snort.rule_matches` checks one
packet and :func:`cybersecuritykit.detection.systems.snort.snort` runs rules
over a trace with Boyer-Moore content search; there is no stream
reassembly, preprocessor or rule optimizer.

*References:* M. Roesch, "Snort: lightweight intrusion detection for
networks", *13th USENIX Systems Administration Conference (LISA)* (1999),
229–238.

.. minigallery:: ../../examples/detection/signatures/plot_03_snort_rules.py

2000 -- Axelsson's base-rate fallacy
------------------------------------

Stefan Axelsson, at Chalmers University of Technology, asked how often an
alarm is right, and answered with Bayes' theorem. Intrusions are rare among
audit records, and the probability that an alarm signals one depends on that
base rate :math:`P(I)` as much as on the detector:

.. math::

   P(I \mid A) = \frac{P(A \mid I)\,P(I)}
   {P(A \mid I)\,P(I) + P(A \mid \lnot I)\,\bigl(1 - P(I)\bigr)}.

For a site with a million audit records a day and two intrusions of ten
records each, :math:`P(I) = 2 \times 10^{-5}`, and even a detector that
catches every intrusion is right about one alarm in five hundred at a 1%
false-alarm rate. For most alarms to be real, the false-alarm rate must fall
to the order of the base rate itself, about :math:`10^{-5}`.

*Implementation:* :func:`cybersecuritykit.detection.systems.baserate.bayesian_detection_rate`
computes both Bayesian detection rates from the base rate and the
detector's two rates, and
:func:`cybersecuritykit.detection.systems.baserate.required_false_alarm_rate`
inverts the formula for a target :math:`P(I \mid A)`; the rates are
numbers, not measured on a detector.

*References:* S. Axelsson, "The base-rate fallacy and the difficulty of
intrusion detection", *ACM Transactions on Information and System Security*
3(3), 186–205 (2000).

.. minigallery:: ../../examples/detection/statistics/plot_02_base_rate_fallacy.py

2000 -- McHugh's critique of the DARPA evaluations
--------------------------------------------------

The 1998 and 1999 DARPA evaluations at MIT Lincoln Laboratory gave intrusion
detection its first shared benchmark: weeks of synthetic background traffic
with labelled attacks, against which dozens of research systems were
scored. John McHugh, at Carnegie Mellon's CERT, pointed out that nobody had
shown the background resembled a real network, or that the attacks were
mixed into it realistically. Mahoney and Chan later found that attributes
such as the TTL and the source addresses separated the attacks from the
background by themselves. A detector could score perfectly by learning the
generator:

.. math::

   \mathrm{TPR}_\text{lab}(f) = 1, \quad \mathrm{FPR}_\text{lab}(f) = 0,
   \qquad \mathrm{TPR}_\text{field}(f) = 0,

for a feature :math:`f` that only the simulation ties to attacks.

*Implementation:* :func:`cybersecuritykit.detection.systems.evaluation.one_feature_rule`
learns which values of one flow feature
(:data:`~cybersecuritykit.detection.systems.evaluation.FLOW_FEATURES`, read by
:func:`cybersecuritykit.detection.systems.evaluation.flow_feature`) mark
attacks in training flows and scores it on test flows; the artifact is
planted by putting every attack in one address block, not taken from the
DARPA data.

*References:* J. McHugh, "Testing intrusion detection systems: a critique
of the 1998 and 1999 DARPA intrusion detection system evaluations as
performed by Lincoln Laboratory", *ACM Transactions on Information and
System Security* 3(4), 262–294 (2000). M. V. Mahoney and P. K. Chan, "An
analysis of the 1999 DARPA/Lincoln Laboratory evaluation data for network
anomaly detection", *RAID 2003*, LNCS 2820, 220–237.

.. minigallery:: ../../examples/detection/evaluation/plot_01_mchugh_artifacts.py

2001 -- Valdes and Skinner's probabilistic alert correlation
------------------------------------------------------------

Once a site ran several sensors, each attack arrived as dozens of alerts:
a network monitor's per packet, a host monitor's per login, all for one
incident. Alfonso Valdes and Keith Skinner, at SRI International, fused them
the way a tracker fuses radar returns. Each alert is compared with every
open *meta-alert*, feature by feature (sources, targets, ports, attack
class, time), and the weighted similarity decides whether it joins the best
match or opens a new one. A *minimum similarity* per feature can veto a
match outright, so that alerts about unrelated hosts never merge:

.. math::

   \mathrm{SIM}(X, Y) = \frac{\sum_j w_j\,\mathrm{sim}_j(X_j, Y_j)}{\sum_j w_j},
   \qquad \mathrm{sim}_j < \text{min}_j \Rightarrow \mathrm{SIM} = 0.

*Implementation:* :func:`cybersecuritykit.detection.systems.correlation.alert_similarity`
scores two alerts over the features of
:data:`~cybersecuritykit.detection.systems.correlation.ALERT_FEATURES`, with an
exponential decay in time, and
:func:`cybersecuritykit.detection.systems.correlation.correlate_alerts`
groups a stream greedily into meta-alerts; the similarity functions are
simple set overlaps, not the paper's attack-class matrices.

*References:* A. Valdes and K. Skinner, "Probabilistic alert correlation",
*RAID 2001*, LNCS 2212, 54–68.

.. minigallery:: ../../examples/detection/monitoring/plot_04_alert_correlation.py

2002 -- Wang, Zhang and Shin's SYN-FIN CUSUM
--------------------------------------------

A SYN flood opens TCP connections that never finish, and a detector at the
edge of a network sees it before the victim does. Haining Wang, Danlu Zhang
and Kang Shin, at the University of Michigan, used the protocol's own
symmetry: in normal traffic almost every connection that opens with a SYN
closes with a FIN or a RST, so their counts track each other whatever the
volume. They normalized the difference per interval by a moving average of
the closing count and ran Page's cumulative-sum test, which accumulates
evidence of a shift in mean and forgets it when the shift is not there:

.. math::

   X_n = \frac{\#\text{SYN}_n - \#\text{FIN}_n}{\bar{F}_{n-1}}, \qquad
   y_n = \max\bigl(0,\ y_{n-1} + X_n - a\bigr), \qquad
   \text{alarm} \iff y_n > N.

*Implementation:* :func:`cybersecuritykit.detection.systems.cusum.syn_fin_cusum`
counts, per interval of a traffic trace, the TCP connections opened and those closed
or rejected, smooths the closing count with an exponential moving average and runs the CUSUM
with a given drift :math:`a` and threshold :math:`N`; the flood comes from
:func:`cybersecuritykit.network.systems.traffic.syn_flood_traffic`, and the
traffic is not split by direction as at a real leaf router.

*References:* H. Wang, D. Zhang and K. G. Shin, "Detecting SYN flooding
attacks", *IEEE INFOCOM* (2002), 1530–1539. E. S. Page, "Continuous
inspection schemes", *Biometrika* 41(1/2), 100–115 (1954).

.. minigallery:: ../../examples/detection/statistics/plot_03_cusum_syn_flood.py

2004 -- Jung et al.'s threshold random walk
-------------------------------------------

A port scanner probes addresses that mostly do not answer; a benign host
mostly connects to servers it knows. Jaeyeon Jung, Vern Paxson, Arthur
Berger and Hari Balakrishnan treated each first contact of a source as a
Bernoulli trial, successful with probability :math:`\theta_0` for a benign
host and :math:`\theta_1` for a scanner, and ran Wald's sequential
probability ratio test on the outcomes. The likelihood ratio walks up on
each failure and down on each success until it leaves the band set by the
target error rates:

.. math::

   \Lambda_n = \prod_{i=1}^{n}
   \frac{\Pr[Y_i \mid \text{scanner}]}{\Pr[Y_i \mid \text{benign}]}, \qquad
   \Lambda_n \ge \eta_1 = \frac{\beta}{\alpha} \Rightarrow \text{scanner},
   \quad \Lambda_n \le \eta_0 = \frac{1-\beta}{1-\alpha} \Rightarrow \text{benign}.

With :math:`\theta_0 = 0.8` and :math:`\theta_1 = 0.2`, a scanner is caught
after four or five attempts on average, against the twenty or more a
fixed-count threshold such as Bro's needed.

*Implementation:* :func:`cybersecuritykit.detection.systems.trw.threshold_random_walk`
runs the walk per source over the first contacts in a traffic trace, and
:func:`cybersecuritykit.detection.systems.trw.trw_expected_attempts` gives
Wald's approximation to the expected number of attempts; a success is
an established connection in the simulated trace, with no handling of hosts that go down.

*References:* J. Jung, V. Paxson, A. W. Berger and H. Balakrishnan, "Fast
portscan detection using sequential hypothesis testing", *IEEE Symposium
on Security and Privacy* (2004), 211–225. A. Wald, *Sequential Analysis*,
Wiley (1947).

.. minigallery:: ../../examples/detection/statistics/plot_04_threshold_random_walk.py

2005 -- Polygraph's signatures for polymorphic worms
----------------------------------------------------

Signature generators of 2004, Autograph and EarlyBird, looked for one long
byte string common to the copies of a spreading worm. A polymorphic worm
defeats them by re-encoding its body on every copy. James Newsome, Brad Karp
and Dawn Song observed that an exploit still has to keep some bytes fixed to
work at all, the protocol framing, the vulnerable field, a return address,
and that these short *invariant tokens* together form a signature even when
none of them alone is specific. Polygraph extracted the tokens common to a
pool of suspicious flows and combined them into a *conjunction* (every token
present), a *token subsequence* (every token, in order) or a Bayes score:

.. math::

   \text{match}_\land(p) \iff \bigwedge_{t \in T} t \sqsubseteq p, \qquad
   \text{match}_\prec(p) \iff t_1 \prec t_2 \prec \cdots \prec t_k \text{ in } p.

*Implementation:* :func:`cybersecuritykit.detection.systems.polygraph.polymorphic_worm`
writes copies of an inert toy request with random filler around fixed
tokens, :func:`cybersecuritykit.detection.systems.polygraph.extract_tokens`
finds the substrings common to every sample, and
:func:`cybersecuritykit.detection.systems.polygraph.polygraph_signature`
builds a ``"longest"``, ``"conjunction"`` or ``"subsequence"`` signature
and measures it with
:func:`cybersecuritykit.detection.systems.polygraph.signature_matches`;
there is no Bayes signature and no clustering of a noisy pool.

*References:* J. Newsome, B. Karp and D. Song, "Polygraph: automatically
generating signatures for polymorphic worms", *IEEE Symposium on Security
and Privacy* (2005), 226–241.

.. minigallery:: ../../examples/detection/signatures/plot_04_polygraph.py

2008 -- Liu, Ting and Zhou's isolation forest
---------------------------------------------

Most anomaly detectors model the normal data, by density or distance, and
flag what does not fit. Fei Tony Liu, Kai Ming Ting and Zhi-Hua Zhou, at
Monash and Nanjing Universities, turned this around: anomalies are few and
different, so random cuts separate them from the rest sooner. An isolation
tree splits a small random sample on a random feature at a random value
until every point is alone, and an anomaly ends up near the root. Averaged
over many trees and normalized by :math:`c(n)`, the expected depth of an
unsuccessful search in a binary search tree of :math:`n` points, the depth
gives a score near 1 for anomalies and below 0.5 for normal points:

.. math::

   s(x, n) = 2^{-\mathbb{E}[h(x)]/c(n)}, \qquad
   c(n) = 2H(n-1) - \frac{2(n-1)}{n}.

Training on small subsamples is a feature, not a shortcut: it keeps dense
clusters of anomalies from masking one another.

*Implementation:* :func:`cybersecuritykit.detection.systems.iforest.isolation_forest`
grows seeded trees on subsamples,
:func:`cybersecuritykit.detection.systems.iforest.isolation_scores` scores
points, and :func:`cybersecuritykit.detection.systems.iforest.average_path_length`
computes :math:`c(n)`; points are lists of floats, here features of
synthetic flows.

*References:* F. T. Liu, K. M. Ting and Z.-H. Zhou, "Isolation forest",
*IEEE International Conference on Data Mining* (2008), 413–422.

.. minigallery:: ../../examples/detection/anomaly/plot_03_isolation_forest.py

2010 -- Sommer and Paxson's closed world
----------------------------------------

Machine learning had succeeded at spam filtering, recommendation and
character recognition, but a decade of papers applying it to network
intrusion detection had produced almost nothing operators deployed. Robin
Sommer and Vern Paxson argued that intrusion detection differs in kind.
Learning finds things similar to what it has seen; an anomaly detector must
find what it has *not* seen, in traffic so diverse that new benign behaviour
appears every day. A model of normal trained in a closed world calls every
new service an attack, each false alarm costs an analyst's time, and the
detector rarely explains why it fired. With :math:`S` the services seen in
training,

.. math::

   \text{alarm}(x) \iff \text{service}(x) \notin S, \qquad
   \text{precision} = \frac{\text{novel attacks}}{\text{novel attacks} + \text{novel benign}}.

*Implementation:* :func:`cybersecuritykit.detection.systems.evaluation.closed_world_detector`
learns the services of a training trace's flows and alarms on any other in
a test trace in which benign clients have begun to use new servers; it is
the simplest possible model of normal, chosen to make the argument visible.

*References:* R. Sommer and V. Paxson, "Outside the closed world: on using
machine learning for network intrusion detection", *IEEE Symposium on
Security and Privacy* (2010), 305–316.

.. minigallery:: ../../examples/detection/evaluation/plot_02_closed_world.py
