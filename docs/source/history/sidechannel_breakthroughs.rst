Side channels: breakthroughs
============================

.. include:: /_generated/nav/sidechannel.rst

.. epigraph::

   "Cryptosystems often take slightly different amounts of time to process
   different inputs."
   -- Paul Kocher, "Timing attacks on implementations of Diffie-Hellman, RSA,
   DSS, and other systems" (1996)

A cipher is a mathematical function, but a device that computes it is a
physical object. It takes time, draws current, radiates, makes sounds and
sometimes computes wrongly, and each of these depends on the data it handles.
A side-channel attack ignores the mathematics and reads the key from that
physics. The breakthroughs on this page are of three kinds: new channels
(time, power, electromagnetic radiation, sound, faults, the cache), new
statistics that pull a key out of a noisy channel (difference of means,
correlation, templates, higher order), and the countermeasures and tests
that answer them (masking, the probing model, leakage assessment).

This chronology traces the ideas behind :mod:`cybersecuritykit.sidechannel`,
from van Eck's monitor in 1985 to acoustic cryptanalysis in 2014. Every
device is simulated: a timing is a count of Montgomery products and extra
reductions plus seeded Gaussian noise, a power trace is Hamming weights plus
noise, and a fault is a bit flip chosen by a seeded generator. Nothing reads
a timer, a sensor or real hardware. The targets are the toy AES of
:mod:`cybersecuritykit.symmetric` and the toy RSA of
:mod:`cybersecuritykit.protocols`, with keys of 32 to 128 bits. The
mathematics of RSA is taught in `blockchainkit's RSA entry
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#rsa-and-the-public-trapdoor>`__
and only summarized here.

.. contents:: Timeline
   :local:
   :depth: 1

1985 -- Van Eck's electromagnetic eavesdropping on video displays
-----------------------------------------------------------------

Military agencies had known since the Second World War that electronic
equipment leaks its signals as radio, and kept the subject secret under the
codename TEMPEST. Wim van Eck, at the Dutch PTT, published the first open
demonstration in 1985: a television set with a few extra parts received the
image of a computer monitor from a distance. A cathode-ray monitor draws its
picture line by line, so its video signal, and the radiation it causes, is a
one-dimensional scan of the image with a fixed period. The receiver lacks
the monitor's synchronization pulses, but can find the line period
:math:`L` as the first strong peak of the autocorrelation

.. math::

   R(\ell) = \sum_t x_t\, x_{t+\ell}, \qquad
   \hat L = \min\{\ell \ge \ell_0 : R(\ell) \ge 0.9 \max_{\ell' \ge \ell_0} R(\ell')\},

and fold the signal into rows of :math:`\hat L` samples. Averaging frames
removes noise. Van Eck's paper moved emission security from classified
standards to the open literature, and its descendants read flat panels,
keyboards and cables.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.emanation.raster_emanation`
turns a small bitmap into a raster signal with blanking intervals and
Gaussian noise, and
:func:`cybersecuritykit.sidechannel.systems.emanation.van_eck_reconstruct`
finds the period and rebuilds the image. The signal is a clean sampled
sequence with an integer line period; a real receiver must tune a carrier,
recover a drifting pixel clock and fight multipath.

*References:* W. van Eck, "Electromagnetic radiation from video display
units: an eavesdropping risk?", *Computers & Security* 4(4), 269–286 (1985).
`DOI <https://doi.org/10.1016/0167-4048(85)90046-X>`__.

.. minigallery:: ../../examples/sidechannel/emanations/plot_01_van_eck.py

1996 -- Kocher's timing attack on modular exponentiation
--------------------------------------------------------

Paul Kocher, then a 22-year-old consultant, showed that the time a device
takes to compute :math:`m^d \bmod n` reveals :math:`d`. Square-and-multiply
runs one multiplication per 1 bit of :math:`d`, and with Montgomery
multiplication each product sometimes needs an extra final subtraction,
depending on its operands. The attacker times many messages and recovers
:math:`d` from the top bit down. Knowing the bits above position :math:`i`,
she can replay the computation for every message and predict, under each
guess for bit :math:`i`, whether the next square needs the extra
reduction. Only the right guess predicts an operation that really happens,
so only its split of the messages separates their mean times:

.. math::

   \Delta_b = \overline{T}\,[\text{extra reduction predicted under } d_i = b]
            - \overline{T}\,[\text{none predicted}], \qquad
   \hat d_i = \arg\max_b \Delta_b .

The paper started the field of implementation attacks, and the standard
defences, constant-time code and blinding the message with a random
:math:`r^e`, date from it.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.timing.modexp_timing_device`
counts Montgomery products and extra reductions on a toy RSA key and adds
noise, and :func:`cybersecuritykit.sidechannel.systems.timing.kocher_timing_attack`
recovers the exponent with the partition of Dhem et al. (1998). The
device's time depends only on the exponentiation, with no other code,
cache effects or interrupts, and keys have 32 to 48 bits.

*References:* P. C. Kocher, "Timing attacks on implementations of
Diffie-Hellman, RSA, DSS, and other systems", *CRYPTO '96*, LNCS 1109,
104–113 (1996). `DOI <https://doi.org/10.1007/3-540-68697-5_9>`__.

.. minigallery:: ../../examples/sidechannel/timing/plot_01_kocher_timing.py

1997 -- Boneh, DeMillo and Lipton's fault attack on RSA-CRT
-----------------------------------------------------------

Smart cards sign with the Chinese remainder theorem: they compute
:math:`s_p = m^{d_p} \bmod p` and :math:`s_q = m^{d_q} \bmod q` and recombine
them, four times faster than one exponentiation modulo :math:`n`. Dan Boneh,
Richard DeMillo and Richard Lipton, at Bellcore, asked what happens when the
hardware makes one error, from a voltage glitch, heat or radiation. If the
error hits only the mod-:math:`q` half, the faulty signature :math:`s'` is
still right modulo :math:`p` and wrong modulo :math:`q`, so one faulty
signature factors the modulus. Arjen Lenstra noticed that the correct
signature is not even needed:

.. math::

   p = \gcd(s - s', n) = \gcd(s'^{\,e} - m,\; n).

The attack made physical fault injection a threat to every algorithm, and
the countermeasure, verifying each signature before releasing it, is now
standard in signing hardware.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.faults.faulty_crt_signer`
flips one random bit of :math:`s_q` in every signature, and
:func:`cybersecuritykit.sidechannel.systems.faults.bdl_fault_attack` applies
either gcd. The fault is an exact single bit flip chosen in software; real
glitches are imprecise and the attacker may need many tries to hit the right
moment.

*References:* D. Boneh, R. A. DeMillo and R. J. Lipton, "On the importance of
checking cryptographic protocols for faults", *EUROCRYPT '97*, LNCS 1233,
37–51 (1997). `DOI <https://doi.org/10.1007/3-540-69053-0_4>`__.

.. minigallery:: ../../examples/sidechannel/faults/plot_01_bellcore_rsa_crt.py

1997 -- Biham and Shamir's differential fault analysis
------------------------------------------------------

The Bellcore attack used the algebra of RSA. Weeks later, Eli Biham and Adi
Shamir showed that symmetric ciphers fall to faults too, by combining fault
injection with their own differential cryptanalysis. They broke DES from
about 200 faulty ciphertexts. On AES the simplest version (Giraud, 2003)
flips one bit of the state just before the final SubBytes. The last round has
no MixColumns, so the fault changes one ciphertext byte, and every guess
:math:`k` for that byte of the last round key must explain a one-bit input
difference:

.. math::

   \mathrm{HW}\bigl(S^{-1}(C_j \oplus k) \oplus S^{-1}(C'_j \oplus k)\bigr) = 1 .

Each faulty pair removes most wrong guesses, and a few pairs per byte leave
one. Inverting the key schedule turns the last round key into the master
key. Later variants (Piret and Quisquater, 2003; Tunstall, Mukhopadhyay and
Ali, 2011) need only one or two faults on AES.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.faults.aes_fault_device`
returns a correct and a faulty ciphertext per plaintext, using the AES of
:mod:`cybersecuritykit.symmetric`, and
:func:`cybersecuritykit.sidechannel.systems.faults.dfa_attack` intersects the
candidate sets. The fault model is Giraud's exact single-bit model on AES
rather than Biham and Shamir's DES; real faults often flip several bits or
whole bytes.

*References:* E. Biham and A. Shamir, "Differential fault analysis of secret
key cryptosystems", *CRYPTO '97*, LNCS 1294, 513–525 (1997). `DOI
<https://doi.org/10.1007/BFb0052259>`__.

.. minigallery:: ../../examples/sidechannel/faults/plot_02_differential_fault_analysis.py

1999 -- Kocher, Jaffe and Jun's simple and differential power analysis
----------------------------------------------------------------------

A smart card's current consumption depends on what its transistors switch,
and an oscilloscope across a small resistor records it. Paul Kocher, Joshua
Jaffe and Benjamin Jun described two attacks. *Simple* power analysis reads
one trace directly: in square-and-multiply, squares and multiplies have
different shapes, so the sequence of operations, and the exponent, can be
read off like a barcode. *Differential* power analysis needs no visible
structure, only statistics. For each guess :math:`k` of a key byte the
attacker splits the traces by one bit of a predicted intermediate value,
such as the first AES S-box output, and subtracts the means:

.. math::

   D_k(t) = \overline{T(t)}\,\bigl[\,S(p \oplus k)_0 = 1\,\bigr]
          - \overline{T(t)}\,\bigl[\,S(p \oplus k)_0 = 0\,\bigr].

For wrong guesses the split is random and :math:`D_k` is noise; for the
right one it peaks where the device handles that bit. The paper, circulated
in 1998, broke nearly every smart card on the market and created the
industry of side-channel evaluation labs.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.power.modexp_power_trace`
and :func:`cybersecuritykit.sidechannel.systems.power.spa_attack` read an RSA
exponent from one trace;
:func:`cybersecuritykit.sidechannel.systems.power.aes_power_traces` and
:func:`cybersecuritykit.sidechannel.systems.power.dpa_attack` attack AES.
Each sample is the Hamming weight of one intermediate value plus Gaussian
noise, aligned to the same instant in every trace; real traces are noisy
analogue signals that must be aligned first.

*References:* P. Kocher, J. Jaffe and B. Jun, "Differential power analysis",
*CRYPTO '99*, LNCS 1666, 388–397 (1999). `DOI
<https://doi.org/10.1007/3-540-48405-1_25>`__.

.. minigallery:: ../../examples/sidechannel/power/plot_01_simple_power_analysis.py
   ../../examples/sidechannel/power/plot_02_differential_power_analysis.py

1999 -- Masking: splitting secrets into random shares
-----------------------------------------------------

The answer to DPA came the same year from two groups. Louis Goubin and
Jacques Patarin proposed to duplicate every variable into random parts, and
Suresh Chari, Charanjit Jutla, Josyula Rao and Pankaj Rohatgi gave the first
analysis of why it works. A secret :math:`x` is never computed directly; the
device holds :math:`d` shares with

.. math::

   x = x_1 \oplus x_2 \oplus \cdots \oplus x_d ,

any :math:`d - 1` of them uniformly random. No single sample depends on
:math:`x`, so first-order DPA fails. Chari et al. showed that the number of
traces an attacker needs grows exponentially with :math:`d` when the
leakage is noisy. A first-order masked AES still leaks through the pair
(mask, masked value): Thomas Messerges showed in 2000 that combining the two
samples, here the product of their centred values, brings the attack back.
That second-order attack is why masking orders and noise are now chosen
together.

*Implementation:* ``aes_power_traces(..., masked=True)`` in
:func:`cybersecuritykit.sidechannel.systems.power.aes_power_traces` leaks a
fresh mask and the masked S-box output on separate samples, and
:func:`cybersecuritykit.sidechannel.systems.masking.second_order_cpa` breaks
it. The device masks only the targeted S-box output, with one mask and no
leakage of the mask's own computation; real masked AES masks every round and
leaks through glitches as well.

*References:* L. Goubin and J. Patarin, "DES and differential power
analysis: the duplication method", *CHES '99*, LNCS 1717, 158–172 (1999).
`DOI <https://doi.org/10.1007/3-540-48059-5_15>`__. S. Chari, C. S. Jutla,
J. R. Rao and P. Rohatgi, "Towards sound approaches to counteract
power-analysis attacks", *CRYPTO '99*, LNCS 1666, 398–412 (1999). `DOI
<https://doi.org/10.1007/3-540-48405-1_26>`__. T. S. Messerges, "Using
second-order power analysis to attack DPA resistant software", *CHES 2000*,
LNCS 1965, 238–251 (2000). `DOI <https://doi.org/10.1007/3-540-44499-8_19>`__.

.. minigallery:: ../../examples/sidechannel/countermeasures/plot_01_masking.py

2001 -- Song, Wagner and Tian's keystroke timing attack on SSH
--------------------------------------------------------------

SSH encrypts everything a user types, but in interactive mode sends each
keystroke in its own packet the moment it is pressed. Dawn Song, David Wagner
and Xuqing Tian showed that the gaps between packets are the gaps between
keystrokes, and those depend on which keys are pressed: two keys typed with
alternate hands follow each other quickly, two with the same finger slowly.
They modelled the latency of each key pair as a Gaussian learned from users,
and ranked candidate passwords with a hidden Markov model:

.. math::

   \Pr[w \mid \tau_1, \ldots, \tau_{n-1}] \propto
   \prod_{i=1}^{n-1} \mathcal{N}\bigl(\tau_i;\, \mu_{w_i w_{i+1}},\, \sigma_{w_i w_{i+1}}^2\bigr).

The timings leaked about one bit per key pair, enough to cut a password
search fifty-fold. The attack showed that traffic analysis defeats
encryption when timing follows the user, and SSH added keystroke-timing
obfuscation in 2023 in response to it and its successors.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.keystroke.keystroke_latencies`
draws latencies from :data:`~cybersecuritykit.sidechannel.systems.keystroke.KEY_PAIR_LATENCIES`,
a model with one Gaussian per hand-and-finger class, and
:func:`cybersecuritykit.sidechannel.systems.keystroke.keystroke_attack` ranks
a dictionary by likelihood. The typist is a synthetic model and the
"packets" are numbers; the paper learned per-pair statistics from real users
and used them on a real network trace.

*References:* D. X. Song, D. Wagner and X. Tian, "Timing analysis of
keystrokes and timing attacks on SSH", *10th USENIX Security Symposium*
(2001). `Paper
<https://www.usenix.org/conference/10th-usenix-security-symposium/timing-analysis-keystrokes-and-timing-attacks-ssh>`__.

.. minigallery:: ../../examples/sidechannel/emanations/plot_02_keystroke_timing.py

2002 -- Chari, Rao and Rohatgi's template attacks
-------------------------------------------------

DPA needs many victim traces because it learns the leakage while attacking.
Suresh Chari, Josyula Rao and Pankaj Rohatgi split the two steps. An
attacker with a copy of the device first *profiles* it: for every value
:math:`v` of the targeted intermediate she fits a multivariate Gaussian
template :math:`(\mu_v, \Sigma_v)` to the samples that leak it. Then a
handful of victim traces is classified by maximum likelihood over the key
guesses:

.. math::

   \hat k = \arg\max_k \sum_{j} \log \mathcal{N}\bigl(\mathbf{t}_j;\,
   \mu_{p_j \oplus k},\, \Sigma_{p_j \oplus k}\bigr).

Templates are the strongest attack in an information-theoretic sense, and
they set the worst case evaluators assume. Their modern successors are
neural-network classifiers trained on the profiling device.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.templates.build_templates`
fits one mean per value of the AddRoundKey output byte :math:`p \oplus k`
on the samples whose class means vary most, and
:func:`cybersecuritykit.sidechannel.systems.templates.template_attack`
scores every guess. The templates share one covariance pooled over all 256
classes and use two points of interest; the paper fitted a covariance per
class over many points.

*References:* S. Chari, J. R. Rao and P. Rohatgi, "Template attacks",
*CHES 2002*, LNCS 2523, 13–28 (2003). `DOI
<https://doi.org/10.1007/3-540-36400-5_3>`__.

.. minigallery:: ../../examples/sidechannel/power/plot_03_template_attack.py

2003 -- Brumley and Boneh's remote timing attack
------------------------------------------------

Kocher's attack timed a device on the attacker's desk. OpenSSL decrypted with
the Chinese remainder theorem and Montgomery multiplication, and the network
added jitter far larger than the effect, so servers were believed safe.
David Brumley and Dan Boneh extracted a 1024-bit key from an OpenSSL server
on the same local network. Werner Schindler had shown (2000) that the number
of extra reductions grows as the base modulo :math:`q` approaches :math:`q`
from below, and falls once it passes. Knowing the top bits of :math:`q` in a
guess :math:`g`, they set the next bit in :math:`g_{hi}` and compared:

.. math::

   q_i = 0 \iff g < q \le g_{hi} \iff T(g) - T(g_{hi})\ \text{is large}.

Averaging each query over a neighbourhood of consecutive values and repeated
samples beat the network noise. OpenSSL turned blinding on by default, and
the paper showed that timing attacks are a network threat.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.remote.crt_timing_server`
simulates the decryption time of a toy RSA-CRT server with network jitter,
and :func:`cybersecuritykit.sidechannel.systems.remote.brumley_boneh_attack`
recovers the smaller prime bit by bit. The server's time is the extra
reduction count alone, without OpenSSL's Karatsuba-versus-schoolbook effect,
and the last few bits are found by trial division where the paper used
Coppersmith's method after half the bits.

*References:* D. Brumley and D. Boneh, "Remote timing attacks are
practical", *Computer Networks* 48(5), 701–716 (2005); first published at
the 12th USENIX Security Symposium (2003). `DOI
<https://doi.org/10.1016/j.comnet.2005.01.010>`__.

.. minigallery:: ../../examples/sidechannel/timing/plot_02_brumley_boneh.py

2003 -- Ishai, Sahai and Wagner's probing model
-----------------------------------------------

Masking needed a way to prove that it works. Yuval Ishai, Amit Sahai and
David Wagner modelled the attacker as a *t-probing* adversary who reads the
values on any :math:`t` wires of a circuit during one run. A circuit is
secure if the joint distribution of every set of :math:`t` probes is
independent of the secret. Linear operations on shares are easy; the
challenge is AND. Their gadget multiplies :math:`d` shares of
:math:`a` and :math:`b` with fresh randomness :math:`r_{ij}` for :math:`i<j`:

.. math::

   r_{ji} = (r_{ij} \oplus a_i b_j) \oplus a_j b_i, \qquad
   c_i = a_i b_i \oplus \bigoplus_{j \ne i} r_{ij}.

ISW proved security against :math:`t` probes with :math:`d = 2t + 1` shares;
Barthe et al. (2016) showed :math:`d = t + 1` suffices for the gadget alone.
Composing such gadgets gives any circuit :math:`t`-probing security at a cost
of :math:`O(t^2)` per gate. Duc, Dziembowski and Faust proved in 2014 that
probing security implies security against noisy leakage, which tied the
model to the DPA of real devices.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.probing.boolean_shares`
splits a bit into shares, :func:`cybersecuritykit.sidechannel.systems.probing.isw_and`
is the ISW gadget, and
:func:`cybersecuritykit.sidechannel.systems.probing.probing_check` enumerates
every probe set and every randomness value of the ISW and a naive gadget.
Exhaustive checking only works for two or three shares; tools such as
maskVerif prove larger gadgets symbolically.

*References:* Y. Ishai, A. Sahai and D. Wagner, "Private circuits: securing
hardware against probing attacks", *CRYPTO 2003*, LNCS 2729, 463–481
(2003). `DOI <https://doi.org/10.1007/978-3-540-45146-4_27>`__.

.. minigallery:: ../../examples/sidechannel/countermeasures/plot_02_isw_probing.py

2004 -- Brier, Clavier and Olivier's correlation power analysis
---------------------------------------------------------------

DPA uses one bit of the predicted intermediate and treats the rest as noise.
Eric Brier, Christophe Clavier and Francis Olivier used a leakage model
instead: CMOS power is roughly linear in the number of switching bits, so
they correlated each sample with the predicted Hamming weight (or Hamming
distance) for every key guess:

.. math::

   \rho_k(t) = \frac{\operatorname{cov}\bigl(T(t),\, \mathrm{HW}(S(p \oplus k))\bigr)}
   {\sigma_{T(t)}\, \sigma_{\mathrm{HW}(S(p \oplus k))}}, \qquad
   \hat k = \arg\max_k \max_t |\rho_k(t)|.

Using all eight bits needs far fewer traces than DPA, avoids DPA's ghost
peaks, and the size of the correlation predicts how many traces any attack
needs. CPA became the workhorse of side-channel evaluation.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.power.cpa_attack`
correlates every sample with the Hamming weight of
:math:`S(p_i \oplus k)` on the traces of
:func:`cybersecuritykit.sidechannel.systems.power.aes_power_traces`. The
simulated device leaks the Hamming weight exactly, so the model is perfect;
real devices leak a mixture of weight and distance with unknown
coefficients.

*References:* E. Brier, C. Clavier and F. Olivier, "Correlation power
analysis with a leakage model", *CHES 2004*, LNCS 3156, 16–29 (2004). `DOI
<https://doi.org/10.1007/978-3-540-28632-5_2>`__.

.. minigallery:: ../../examples/sidechannel/power/plot_04_correlation_power_analysis.py

2005 -- Bernstein's AES cache-timing attack
-------------------------------------------

Fast AES software uses lookup tables indexed by :math:`p_i \oplus k_i` in the
first round. Whether a lookup hits the cache depends on that index, so the
encryption time depends on the key, even though the code has no branch on
secret data. Daniel Bernstein profiled an identical server with a known key
:math:`k'`, recording the mean time :math:`\bar t'_i(v)` for each value of
each plaintext byte, then collected the same profile :math:`\bar t_i(v)` from
the target. The target's profile is the reference shifted by
:math:`k_i \oplus k'_i`:

.. math::

   \hat k_i = k'_i \oplus \arg\max_{\delta}
   \sum_v \bigl(\bar t_i(v) - \bar t_i\bigr)\bigl(\bar t'_i(v \oplus \delta) - \bar t'_i\bigr).

He recovered a full AES key from an OpenSSL server across a network. The
same year Dag Arne Osvik, Adi Shamir and Eran Tromer introduced
*prime+probe*: an attacker on the same machine fills cache sets with her own
data, lets the victim run, and times her own reloads to see which sets the
victim touched. Yarom and Falkner's *Flush+Reload* (2014) sharpened this to
single cache lines of shared memory, and Kocher's and Lipp's *Spectre* and
*Meltdown* (2018) used the same cache channel to read data the processor
had touched only speculatively. Rowhammer (Kim et al., 2014) showed the
reverse direction, memory accesses that cause faults rather than leak.
Bernstein's attack is why AES moved into constant-time instructions
(AES-NI) and bitsliced software.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.cache.cache_timing_device`
simulates an AES server whose time depends on the cache lines and table
entries its first-round lookups touch,
:func:`cybersecuritykit.sidechannel.systems.cache.timing_profile` records the
per-byte profile, and
:func:`cybersecuritykit.sidechannel.systems.cache.bernstein_attack` correlates
profiles. Each machine draws fixed line and entry delays from its seed, plus noise;
real cache behaviour involves associativity, prefetching and the operating
system. Prime+probe, Flush+Reload, Rowhammer and Spectre are described here
only.

*References:* D. J. Bernstein, "Cache-timing attacks on AES", technical
report (2005). `Paper <https://cr.yp.to/antiforgery/cachetiming-20050414.pdf>`__.
D. A. Osvik, A. Shamir and E. Tromer, "Cache attacks and countermeasures:
the case of AES", *CT-RSA 2006*, LNCS 3860, 1–20 (2006). `DOI
<https://doi.org/10.1007/11605805_1>`__.

.. minigallery:: ../../examples/sidechannel/timing/plot_03_bernstein_cache_timing.py

2011 -- TVLA: leakage assessment by Welch's t-test
--------------------------------------------------

Certifying a device by running every known attack is slow and never
complete. At NIST's 2011 Non-Invasive Attack Testing workshop, Gilbert
Goodwill, Benjamin Jun, Josh Jaffe and Pankaj Rohatgi of Cryptography
Research proposed Test Vector Leakage Assessment. It asks only whether the
power consumption depends on the data at all: record traces for one fixed
input and for random inputs, interleaved, and compute Welch's :math:`t`
statistic at every sample,

.. math::

   t = \frac{\bar X_{\text{fixed}} - \bar X_{\text{random}}}
   {\sqrt{s^2_{\text{fixed}} / n_{\text{fixed}} + s^2_{\text{random}} / n_{\text{random}}}},
   \qquad |t| > 4.5 \Rightarrow \text{leak}.

The threshold 4.5 keeps the false-positive rate per sample near
:math:`10^{-5}`. A failed test does not give a key, but a passed test rules
out a whole class of first-order attacks. TVLA became the basis of the ISO
17825 testing standard; higher-order variants test masked devices.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.tvla.tvla` runs
the fixed-versus-random test on two sets of traces from
:func:`cybersecuritykit.sidechannel.systems.power.aes_power_traces`, with
:data:`~cybersecuritykit.sidechannel.systems.tvla.TVLA_THRESHOLD` as the
threshold. The test is first order and on one pair of sets; the methodology
repeats it on two independent sets and on several specific intermediates.

*References:* G. Goodwill, B. Jun, J. Jaffe and P. Rohatgi, "A testing
methodology for side-channel resistance validation", *NIST Non-Invasive
Attack Testing Workshop* (2011). `Paper
<https://csrc.nist.gov/csrc/media/events/non-invasive-attack-testing-workshop/documents/08_goodwill.pdf>`__.

.. minigallery:: ../../examples/sidechannel/countermeasures/plot_03_tvla.py

2013 -- Lucky Thirteen: a timing padding oracle in TLS
------------------------------------------------------

Vaudenay's 2002 padding oracle had been fixed in TLS by sending one error
for bad padding and bad MACs, and by computing the MAC even when the padding
was wrong. Nadhem AlFardan and Kenneth Paterson showed that the fix still
leaked. With invalid padding the receiver assumes no padding, so the
HMAC-SHA-1 runs over more bytes, and the number of compression functions,

.. math::

   \text{compressions}(\ell) = \Bigl\lfloor \frac{64 + 13 + \ell + 9 + 63}{64} \Bigr\rfloor,
   \qquad \ell = \text{payload bytes after stripping the padding},

can grow by one: about a microsecond, visible on a local network. The 13
bytes of TLS header in the MAC are what put the boundary where the attacker
can use it. By xoring guesses into the previous ciphertext block and timing
the response, the attacker recovers plaintext bytes from the end of a block.
Fixing it took constant-time MAC verification across every TLS library, and
TLS 1.3 removed CBC mode altogether. HMAC itself is taught in `blockchainkit's
HMAC entry
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#hmac-keyed-hashing-done-right>`__.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.lucky13.tls_cbc_seal`
builds a MAC-then-encrypt record with the AES-CBC of
:mod:`cybersecuritykit.symmetric` and stdlib HMAC-SHA-1,
:func:`cybersecuritykit.sidechannel.systems.lucky13.lucky13_receiver`
reports the compression count plus noise, and
:func:`cybersecuritykit.sidechannel.systems.lucky13.lucky13_attack` recovers
the trailing plaintext bytes of a block. Each guess is a fresh simulated record
with no session to tear down; in real TLS every error ends the connection,
so the attack needs a client that repeats its request.

*References:* N. J. AlFardan and K. G. Paterson, "Lucky Thirteen: breaking
the TLS and DTLS record protocols", *IEEE Symposium on Security and Privacy*,
526–540 (2013). `DOI <https://doi.org/10.1109/SP.2013.42>`__.

.. minigallery:: ../../examples/sidechannel/timing/plot_04_lucky_thirteen.py

2014 -- Genkin, Shamir and Tromer's acoustic cryptanalysis
----------------------------------------------------------

Computers make high-pitched noise as their voltage regulators respond to
the processor's load. Daniel Genkin, Adi Shamir and Eran Tromer recorded a
laptop decrypting with GnuPG, using a parabolic microphone from four metres
and later a phone placed next to it, and extracted 4096-bit RSA keys in an
hour. They chose ciphertexts so that, during the exponentiation modulo
:math:`q`, the operand has many zero limbs exactly when the next bit of
:math:`q` is set, which changes the processor's load and shifts the
spectrum. With the known top bits :math:`q_{\text{top}}` they send

.. math::

   c = (\text{known prefix} \,\|\, 0 \,\|\, 1 1 \cdots 1), \qquad
   q_i = 1 \iff c < q \iff c \bmod q = c ,

so when the bit is one the residue keeps all its ones, and the tone is
distinctive. GnuPG added ciphertext blinding
in response, and the authors went on to extract keys through the laptop's
ground potential and its electromagnetic field.

*Implementation:* :func:`cybersecuritykit.sidechannel.systems.acoustic.acoustic_decryption_device`
returns a tone frequency that falls with the Hamming weight of
:math:`c \bmod q`, and
:func:`cybersecuritykit.sidechannel.systems.acoustic.acoustic_attack` recovers
:math:`q` bit by bit. The "sound" is one number per decryption; the real
attack analyses spectrograms of audio recordings, and the leakage comes
from GnuPG's multiplication routine rather than a Hamming weight.

*References:* D. Genkin, A. Shamir and E. Tromer, "RSA key extraction via
low-bandwidth acoustic cryptanalysis", *CRYPTO 2014*, LNCS 8616, 444–461
(2014). `DOI <https://doi.org/10.1007/978-3-662-44371-2_25>`__.

.. minigallery:: ../../examples/sidechannel/emanations/plot_03_acoustic_cryptanalysis.py
