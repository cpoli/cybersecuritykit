Authentication: breakthroughs
=============================

.. include:: /_generated/nav/auth.rst

.. epigraph::

   "A method of user password authentication is described which is secure
   even if an intruder can read the system's data, and can tamper with or
   eavesdrop on the communication between the user and the system."
   -- Leslie Lamport, *Password Authentication with Insecure Communication*,
   1981

Authentication asks a system to tell its users apart from everyone else,
usually by something they know. Every scheme on this page answers an attack
on the one before. Password files were stolen, so they were hashed. Hashed
files were guessed against, so the hash was salted and then slowed down,
first in time and later in memory. Passwords were sniffed and replayed, so
they became one-time codes and challenge-response, and finally keys that the
browser binds to the site. Running alongside those changes is a body of
measurement: how people really choose passwords, how fast the popular ones
fall, and which metrics capture that.

This chronology traces the ideas behind :mod:`cybersecuritykit.auth`, from
Wilkes's one-way password file of 1968 to WebAuthn in 2019. :math:`H` is a
hash function, :math:`\|` is concatenation, and :math:`p_i` is the
probability of the :math:`i`-th most popular password, so that
:math:`p_1 \ge p_2 \ge \dots`. Each entry states the problem, gives the
mechanism and its key equation, and links the code and a gallery example that
reproduce it. Everything runs on toy targets. Password corpora come from a
seeded model of how users choose and decorate words, never from a real
leaked list. Hashes are SHA-256 standing in for DES, Blowfish and BLAKE2b,
and costs are small, so every example runs in seconds. Topics shared with
blockchainkit are taught there in full and only summarized here:
`Lamport hash chains
<https://cpoli.github.io/blockchainkit/history/structures_breakthroughs.html#lamport-s-hash-chains-and-one-time-passwords>`__,
`PBKDF2
<https://cpoli.github.io/blockchainkit/history/wallets_breakthroughs.html#pbkdf2-stretching-passwords-into-keys>`__
and `scrypt
<https://cpoli.github.io/blockchainkit/history/wallets_breakthroughs.html#scrypt-and-memory-hard-key-derivation>`__.

.. contents:: Timeline
   :local:
   :depth: 1

1968 -- Wilkes's one-way password storage
-----------------------------------------

The first time-sharing systems kept every user's password in a file that the
login program read, and the file leaked. MIT's CTSS, according to the later
recollections of the people who ran it, printed its password file to every
terminal at least once when an editor's temporary files were swapped. In
*Time-Sharing Computer Systems*, Maurice Wilkes described the remedy that
Roger Needham had built into the Cambridge Titan system. The system stores
only the result of a one-way function and compares results at login:

.. math::

   \text{stored}(u) = H(p_u), \qquad
   \text{accept } p \iff H(p) = \text{stored}(u).

A stolen file then does not list the passwords. It still leaks in two ways.
Equal passwords have equal entries, and anyone can hash a dictionary once and
look every entry up.

*Implementation:* :func:`cybersecuritykit.auth.systems.storage.password_file`
with ``salt_bits=0`` builds an unsalted file, and
:func:`cybersecuritykit.auth.systems.storage.precomputed_attack` hashes a
word list once and matches every record. Titan used a one-way function built
for the purpose; the toy uses a single SHA-256.

*References:* M. V. Wilkes, *Time-Sharing Computer Systems*, Macdonald and
American Elsevier (1968), crediting R. M. Needham with the one-way password
file.

.. minigallery:: ../../examples/auth/storage/plot_10_wilkes_one_way_storage.py

1979 -- Morris and Thompson: salt and crypt(3)
----------------------------------------------

Robert Morris and Ken Thompson studied the Unix password file and found that
a one-way file was not enough. On a PDP-11, a dictionary of likely passwords
could be encrypted in minutes and then compared with every entry at once.
They made two changes in Seventh Edition Unix. The encryption became slow,
with DES applied 25 times. Each entry also got a 12-bit random salt, which
perturbs the encryption and is stored next to the result:

.. math::

   \text{stored}(u) = \big(s_u,\ E^{25}_{p_u, s_u}(0)\big), \qquad
   s_u \in \{0, \dots, 2^{12} - 1\}.

The same password now has 4,096 different entries, so one table computed in
advance no longer matches every user. An attacker must hash each guess once
per distinct salt.

*Implementation:* :func:`cybersecuritykit.auth.systems.storage.hash_password`
iterates SHA-256 over the salt and the password ``rounds`` times, and
:func:`cybersecuritykit.auth.systems.storage.guessing_attack` counts the
hashes a guessing attack pays per salt. The DES-based crypt(3) is replaced by
SHA-256.

*References:* R. Morris and K. Thompson, "Password security: a case history",
*Communications of the ACM* 22(11), 594–597 (1979).
`DOI <https://doi.org/10.1145/359168.359172>`__.

.. minigallery:: ../../examples/auth/storage/plot_01_salted_password_file.py

1981 -- Lamport's hash-chain one-time passwords
-----------------------------------------------

A password that crosses a network can be recorded and replayed. Leslie
Lamport removed the reusable secret. The user hashes a secret :math:`s`
:math:`n` times and gives the server only the end of the chain. Each login
reveals the previous link, which the server checks and then stores:

.. math::

   x_i = H^{i}(s), \qquad \text{accept } y \iff H(y) = x_{\text{stored}},
   \quad x_{\text{stored}} \leftarrow y.

An eavesdropper who sees :math:`x_{n-1}` would need a preimage of it to log
in next time, and a stolen server file holds only values that have already
been used. S/KEY (RFC 1760) and OTP (RFC 2289) deployed the scheme.
blockchainkit teaches the hash chain itself in its `Lamport hash chain entry
<https://cpoli.github.io/blockchainkit/history/structures_breakthroughs.html#lamport-s-hash-chains-and-one-time-passwords>`__.
That page also covers `Lamport's one-time signatures
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#lamport-s-one-time-signatures-from-a-hash>`__,
a different construction. This entry adds only the login protocol and its
cost: the user's device recomputes up to :math:`n` hashes per login unless it
keeps checkpoints.

*Implementation:* :func:`cybersecuritykit.auth.systems.lamport.lamport_chain`,
:func:`cybersecuritykit.auth.systems.lamport.lamport_server` and
:func:`cybersecuritykit.auth.systems.lamport.lamport_verify`. The hash is
SHA-256 rather than S/KEY's folded MD4, and there is no seed or sequence
number on the wire.

*References:* L. Lamport, "Password authentication with insecure
communication", *Communications of the ACM* 24(11), 770–772 (1981).
`DOI <https://doi.org/10.1145/358790.358797>`__.

.. minigallery:: ../../examples/auth/otp/plot_11_lamport_hash_chains.py

1990 -- Klein's dictionary cracking
-----------------------------------

Salting raised the cost of guessing but did not change which guesses work.
Daniel Klein collected about 15,000 real password entries and ran a cracker
against them. It tried a dictionary of words, names and places, and then the
same dictionary transformed by simple rules: capitalization, reversal,
doubling, letter-for-digit swaps and appended digits. A rule set
:math:`R` turns a dictionary :math:`D` into

.. math::

   G = \bigcup_{r \in R} \{\, r(w) : w \in D \,\},
   \qquad |G| \le |R| \cdot |D|,

and he recovered roughly a quarter of the passwords. The rules cost only a
constant factor more guesses, yet they reach the decorated words that users
believe are safe. Every later cracker kept the idea.

*Implementation:* :func:`cybersecuritykit.auth.systems.dictionary.mangle`
applies the rules in :data:`cybersecuritykit.auth.systems.dictionary.RULES`,
and :func:`cybersecuritykit.auth.systems.dictionary.dictionary_attack` runs
the result against a salted file. The rules are a small subset of Klein's,
applied to a synthetic vocabulary rather than a real dictionary.

*References:* D. V. Klein, "Foiling the cracker: a survey of, and
improvements to, password security", *Proceedings of the USENIX UNIX
Security Workshop II*, 5–14 (1990).

.. minigallery:: ../../examples/auth/cracking/plot_04_klein_mangling_rules.py

1993 -- Daugman's iris codes and the FAR/FRR trade-off
------------------------------------------------------

A biometric is never matched exactly, so its decision is a threshold.
John Daugman encoded the texture of an iris as a 2,048-bit code and compared
two codes by their fractional Hamming distance. His insight was to treat
recognition as a test of statistical independence. Codes from different eyes
disagree like independent coin flips, so an impostor's distance is binomial
around one half with :math:`N` effective degrees of freedom, and the
false-accept rate at a threshold :math:`\tau` is a binomial tail:

.. math::

   \mathrm{FAR}(\tau) = \sum_{m=0}^{\lfloor \tau N \rfloor}
   \binom{N}{m} 2^{-N}, \qquad
   \mathrm{FRR}(\tau) = P(\text{genuine distance} > \tau).

Lowering :math:`\tau` trades false accepts against false rejects, and the
equal error rate is where the two curves cross. The impostor tail falls so
fast that iris codes could search large databases.

*Implementation:* :func:`cybersecuritykit.auth.systems.biometrics.iris_scores`
draws genuine and impostor distances,
:func:`cybersecuritykit.auth.systems.biometrics.far_frr` and
:func:`cybersecuritykit.auth.systems.biometrics.equal_error_rate` measure the
trade-off, and
:func:`cybersecuritykit.auth.systems.biometrics.daugman_false_match` gives the
binomial tail with :math:`N = 249`, Daugman's later fit. The toy draws bits
from the two binomial models directly instead of encoding images.

*References:* J. G. Daugman, "High confidence visual recognition of persons
by a test of statistical independence", *IEEE Transactions on Pattern
Analysis and Machine Intelligence* 15(11), 1148–1161 (1993).
`DOI <https://doi.org/10.1109/34.244676>`__.

.. minigallery:: ../../examples/auth/biometrics/plot_17_daugman_iris_codes.py

1996 -- challenge-response (CHAP)
---------------------------------

PPP's Password Authentication Protocol sent the password across the link in
the clear. The Challenge Handshake Authentication Protocol keeps the secret
off the wire. The authenticator sends an identifier and a fresh random
challenge, and the peer answers with a hash of the three:

.. math::

   r = \mathrm{MD5}(\text{id} \,\|\, \text{secret} \,\|\, \text{challenge}).

A recorded response does not answer the next challenge, so replay fails. The
response is still a salted hash of the secret, though, and an eavesdropper
can test guesses against it offline. The server must also keep the secret
itself to compute :math:`r`, so a stolen server database is worse than a
stolen password file.

*Implementation:* :func:`cybersecuritykit.auth.systems.chap.chap_response`,
:func:`cybersecuritykit.auth.systems.chap.chap_verify` and
:func:`cybersecuritykit.auth.systems.chap.chap_exchange` simulate the
protocol, and
:func:`cybersecuritykit.auth.systems.chap.chap_dictionary_attack` cracks
recorded exchanges. Challenges come from a seeded generator, and there is no
PPP framing or periodic re-challenge.

*References:* W. Simpson, "PPP Challenge Handshake Authentication Protocol
(CHAP)", RFC 1994 (1996).
`DOI <https://doi.org/10.17487/RFC1994>`__.

.. minigallery:: ../../examples/auth/challenge/plot_14_chap_challenge_response.py

1999 -- bcrypt and tunable cost
-------------------------------

Morris and Thompson fixed crypt's cost at 25 DES encryptions, and hardware
made that cheap within a decade. Niels Provos and David Mazières designed a
hash whose cost is a parameter stored with the hash. bcrypt's expensive key
schedule, EksBlowfish, alternately mixes the password and the salt into the
cipher state :math:`2^{c}` times before encrypting a constant:

.. math::

   \text{work}(c) \propto 2^{c}, \qquad
   c' = c + \log_2 \frac{\text{speed}'}{\text{speed}}.

When computers get faster, the cost rises at the next login, so the
defender's time per hash stays constant and the attacker's work per guess
grows with it. PBKDF2, the iteration-count design that standards adopted, is
covered in `blockchainkit's PBKDF2 entry
<https://cpoli.github.io/blockchainkit/history/wallets_breakthroughs.html#pbkdf2-stretching-passwords-into-keys>`__.

*Implementation:* :func:`cybersecuritykit.auth.systems.slowhash.eks_hash`
keeps the schedule and counts its work, and
:func:`cybersecuritykit.auth.systems.slowhash.adaptive_cost` gives the cost
that holds the time constant. Blowfish's key setup is replaced by SHA-256 over
the running state, so the hashes are not bcrypt's.

*References:* N. Provos and D. Mazières, "A future-adaptable password scheme",
*Proceedings of the 1999 USENIX Annual Technical Conference, FREENIX Track*,
81–91 (1999).

.. minigallery:: ../../examples/auth/storage/plot_02_bcrypt_adaptive_cost.py

2003 -- Oechslin's rainbow tables
---------------------------------

Martin Hellman showed in 1980 that a hash can be inverted with less than a
full table. Store only the start and end of long chains that alternate the
hash with a reduction function back into the password space, and rebuild a
chain when a lookup lands on its end. Chains in Hellman's tables merge when
they collide, so he needed many tables. Philippe Oechslin used a different
reduction function :math:`R_j` in every column :math:`j` of one table:

.. math::

   x_{j+1} = R_j\big(H(x_j)\big), \qquad
   \text{lookup cost} \le \sum_{j=1}^{t} j = \frac{t(t+1)}{2}.

Two chains now merge only if they collide in the same column. One table does
the work of many, and lookups were about seven times faster on Windows LAN
Manager hashes. Rainbow tables need unsalted hashes, so salts defeat them.

*Implementation:*
:func:`cybersecuritykit.auth.systems.rainbow.rainbow_table`,
:func:`cybersecuritykit.auth.systems.rainbow.rainbow_lookup` and
:func:`cybersecuritykit.auth.systems.rainbow.rainbow_coverage`. The password
space is tiny so that coverage can be checked exhaustively, and the hash is
SHA-256 rather than LM.

*References:* P. Oechslin, "Making a faster cryptanalytic time-memory
trade-off", *Advances in Cryptology -- CRYPTO 2003*, LNCS 2729, 617–630
(2003). `DOI <https://doi.org/10.1007/978-3-540-45146-4_36>`__.

.. minigallery:: ../../examples/auth/cracking/plot_05_oechslin_rainbow_tables.py

2005 -- HOTP (RFC 4226)
-----------------------

Hash chains run out, and every vendor's token computed its codes differently.
The Initiative for Open Authentication published an open algorithm built on
HMAC. Token and server share a key :math:`K` and a counter :math:`C`. Dynamic
truncation picks four bytes of the tag at an offset given by its last nibble,
and the code is that 31-bit number reduced to a few decimal digits:

.. math::

   \mathrm{HOTP}(K, C) = \mathrm{Trunc}\big(\mathrm{HMAC\text{-}SHA1}(K, C)\big)
   \bmod 10^{d}.

The server accepts a short look-ahead window to resynchronize a token pressed
too often. With look-ahead :math:`w` and :math:`a` attempts, a blind guesser
succeeds with probability at most about :math:`a w / 10^{d}`, which the RFC
uses to size :math:`d` and the throttling.

*Implementation:* :func:`cybersecuritykit.auth.systems.otp.hotp`,
:func:`cybersecuritykit.auth.systems.otp.hotp_verify` and
:func:`cybersecuritykit.auth.systems.otp.hotp_guess_probability`. The codes are
the real ones and pass the RFC's test vectors; the provisioning and
throttling around them are not modeled.

*References:* D. M'Raihi, M. Bellare, F. Hoornaert, D. Naccache and O. Ranen,
"HOTP: an HMAC-based one-time password algorithm", RFC 4226 (2005).
`DOI <https://doi.org/10.17487/RFC4226>`__.

.. minigallery:: ../../examples/auth/otp/plot_12_hotp_counter_codes.py

2009 -- Weir's probabilistic context-free grammar cracking
----------------------------------------------------------

Mangling rules are written by hand, and their order is a guess. Matt Weir and
colleagues learned the order from leaked passwords instead. They split each
password into runs of letters, digits and symbols, for example
``L4 D2 S1`` for ``kabo42!``, and estimated a probabilistic grammar from the
counts. A guess is a base structure filled with terminals, and its
probability is the product:

.. math::

   P(\text{guess}) = P(\text{structure}) \prod_{i} P(\text{terminal}_i
   \mid \text{run}_i).

A priority queue with their "pivot" rule emits guesses in decreasing
probability, each exactly once. Against the MySpace list the grammar cracked
between 28% and 129% more passwords than John the Ripper's default rules at
the same number of guesses.

*Implementation:* :func:`cybersecuritykit.auth.systems.pcfg.segment`,
:func:`cybersecuritykit.auth.systems.pcfg.train_pcfg` and
:func:`cybersecuritykit.auth.systems.pcfg.pcfg_guesses`. Weir et al. filled
letter runs from an external dictionary; the toy learns them from the
synthetic training corpus too.

*References:* M. Weir, S. Aggarwal, B. de Medeiros and B. Glodek, "Password
cracking using probabilistic context-free grammars", *2009 IEEE Symposium on
Security and Privacy*, 391–405 (2009).
`DOI <https://doi.org/10.1109/SP.2009.8>`__.

.. minigallery:: ../../examples/auth/cracking/plot_06_weir_pcfg_guessing.py

2011 -- TOTP (RFC 6238) and clock drift
---------------------------------------

An HOTP counter falls out of step when the button is pressed without a login.
TOTP replaces the counter with the number of time steps of :math:`X` seconds
since :math:`T_0`:

.. math::

   \mathrm{TOTP}(K, t) = \mathrm{HOTP}\big(K, \lfloor (t - T_0)/X \rfloor\big),
   \qquad X = 30\ \text{s}.

Token and server stay in step as long as their clocks agree. A token clock
that drifts eventually leaves the window the server accepts, so the RFC
recommends that the server record the offset of each accepted code and move
its window with it. RFC 6238 also extends HOTP to HMAC-SHA-256 and
HMAC-SHA-512.

*Implementation:* :func:`cybersecuritykit.auth.systems.otp.totp`,
:func:`cybersecuritykit.auth.systems.otp.totp_verify` and
:func:`cybersecuritykit.auth.systems.otp.totp_drift`, which simulates one
login a day from a drifting token with and without resynchronization. The
codes pass the RFC's test vectors for all three hashes; the drift is a
constant rate rather than a measured clock.

*References:* D. M'Raihi, S. Machani, M. Pei and J. Rydell, "TOTP: time-based
one-time password algorithm", RFC 6238 (2011).
`DOI <https://doi.org/10.17487/RFC6238>`__.

.. minigallery:: ../../examples/auth/otp/plot_13_totp_clock_drift.py

2011 -- composition policies versus length (Komanduri et al.)
-------------------------------------------------------------

Administrators had long required passwords with digits, symbols and capitals,
on the belief that complexity makes them hard to guess. Saranga Komanduri and
colleagues tested the belief. They assigned 5,000 participants to one of
several composition policies, then measured both entropy estimates and the
number of guesses a cracker needed. A sixteen-character minimum with no other
rule, ``basic16``, beat the eight-character ``comprehensive8`` policy (upper
and lower case, a digit, a symbol and a dictionary check) on guessability,
and users found it easier. For a policy :math:`\pi` they compared

.. math::

   H_1(\pi) = -\sum_i p_i(\pi) \log_2 p_i(\pi)
   \quad \text{with} \quad
   \Pr[\text{cracked after } g \text{ guesses} \mid \pi].

The two measures did not always agree, which motivated the guessing metrics
of the next entry.

*Implementation:* :func:`cybersecuritykit.auth.systems.corpus.synthetic_corpus`
draws passwords from a seeded user model under the policies in
:data:`cybersecuritykit.auth.systems.corpus.POLICIES`, and
:func:`cybersecuritykit.auth.systems.corpus.complies` checks a password. The
users are simulated; the study's participants were real people recruited on
Mechanical Turk.

*References:* S. Komanduri, R. Shay, P. G. Kelley, M. L. Mazurek, L. Bauer,
N. Christin, L. F. Cranor and S. Egelman, "Of passwords and people: measuring
the effect of password-composition policies", *Proceedings of CHI 2011*,
2595–2604 (2011). `DOI <https://doi.org/10.1145/1978942.1979321>`__.

.. minigallery:: ../../examples/auth/metrics/plot_07_komanduri_composition_policies.py

2012 -- Bonneau's guessing metrics
----------------------------------

Shannon entropy averages over the whole distribution, but an attacker
guesses the most popular passwords first. Joseph Bonneau measured that
directly on an anonymized sample of 70 million Yahoo! passwords. The
:math:`\beta`-success rate is the mass of the :math:`\beta` most likely
passwords, and the :math:`\alpha`-guesswork is the expected work to break a
fraction :math:`\alpha` of accounts. Both are converted to bits, so that a
uniform distribution over :math:`2^k` passwords scores :math:`k` on every
metric:

.. math::

   \lambda_\beta = \sum_{i=1}^{\beta} p_i, \qquad
   \tilde{\lambda}_\beta = \log_2 \frac{\beta}{\lambda_\beta}.

Bonneau found fewer than 10 bits of security against an online attacker on real
passwords, far fewer than entropy estimates suggest.

*Implementation:* :func:`cybersecuritykit.auth.systems.metrics.shannon_entropy`,
:func:`cybersecuritykit.auth.systems.metrics.min_entropy`,
:func:`cybersecuritykit.auth.systems.metrics.success_rate_bits`,
:func:`cybersecuritykit.auth.systems.metrics.guesswork_bits` and
:func:`cybersecuritykit.auth.systems.metrics.guessing_metrics`. They run on a
synthetic sample of thousands, without the paper's corrections for sampling
error.

*References:* J. Bonneau, "The science of guessing: analyzing an anonymized
corpus of 70 million passwords", *2012 IEEE Symposium on Security and
Privacy*, 538–552 (2012). `DOI <https://doi.org/10.1109/SP.2012.49>`__.

.. minigallery:: ../../examples/auth/metrics/plot_08_bonneau_guessing_metrics.py

2013 -- Juels-Rivest honeywords
-------------------------------

Password files kept being stolen and cracked, often long before anyone
noticed. Ari Juels and Ronald Rivest made the theft detectable. Each account
stores :math:`k` sweetwords: the real password and :math:`k - 1` honeywords
that look like it. A separate, hardened honeychecker holds only the index of
the real one. A thief who cracks every hash must still pick a sweetword, and
logging in with a honeyword raises an alarm:

.. math::

   P(\text{alarm per attempt}) = 1 - \frac{1}{k}, \qquad
   P(\text{no alarm in } m \text{ accounts}) = k^{-m}.

The scheme changes nothing for users, and its strength rests on how well the
honeywords imitate real choices.

*Implementation:* :func:`cybersecuritykit.auth.systems.honeywords.honeywords`
generates sweetwords by the paper's chaffing-by-tail-tweaking with
:math:`t = 3`, :func:`cybersecuritykit.auth.systems.honeywords.honeychecker_login`
classifies a login, and
:func:`cybersecuritykit.auth.systems.honeywords.honeyword_attack` simulates a
thief. The honeychecker is an in-memory index, not a separate server.

*References:* A. Juels and R. L. Rivest, "Honeywords: making
password-cracking detectable", *Proceedings of ACM CCS 2013*, 145–160
(2013). `DOI <https://doi.org/10.1145/2508859.2516671>`__.

.. minigallery:: ../../examples/auth/breach/plot_16_juels_rivest_honeywords.py

2015 -- Argon2 and memory hardness
----------------------------------

Slowing a hash down in time does not slow down an attacker with GPUs or
custom chips, which compute thousands of hashes in parallel. Colin
Percival's scrypt, taught in `blockchainkit's scrypt entry
<https://cpoli.github.io/blockchainkit/history/wallets_breakthroughs.html#scrypt-and-memory-hard-key-derivation>`__,
made the hash need memory as well, since memory costs chip area. Argon2, by
Alex Biryukov, Daniel Dinu and Dmitry Khovratovich, won the Password Hashing
Competition in 2015. It fills an array of :math:`m` blocks, each from the
previous block and an earlier one:

.. math::

   B_i = G\big(B_{i-1},\ B_{\phi(i)}\big), \qquad \phi(i) < i - 1.

An attacker who stores only every :math:`k`-th block must recompute the
missing ones on demand. The penalty grows much faster than the memory saved,
so the time-area product rises as memory is cut.

*Implementation:*
:func:`cybersecuritykit.auth.systems.memoryhard.memory_hard_hash` follows
Argon2i's data-independent addressing on one lane, and
:func:`cybersecuritykit.auth.systems.memoryhard.tradeoff_attack` counts the
recomputation penalty. The blocks are SHA-256 digests rather than 1 KiB
BLAKE2b blocks, and there are no passes, lanes or Argon2d mode.

*References:* A. Biryukov, D. Dinu and D. Khovratovich, "Argon2: new
generation of memory-hard functions for password hashing and other
applications", *2016 IEEE European Symposium on Security and Privacy*,
292–302 (2016). `DOI <https://doi.org/10.1109/EuroSP.2016.31>`__.

.. minigallery:: ../../examples/auth/storage/plot_03_argon2_memory_hardness.py

2017 -- Zipf's law in passwords (Wang et al.)
---------------------------------------------

Bonneau's metrics need a distribution, and leaked samples see only part of
it. Ding Wang and colleagues found that across many leaked corpora the
frequency of the :math:`r`-th most popular password follows a power law:

.. math::

   f_r = \frac{C}{r^{s}}, \qquad
   \log f_r = \log C - s \log r, \qquad 0.5 \lesssim s \lesssim 0.9.

They fit the law by least squares on the log-log rank-frequency plot after
dropping the rarest passwords. A few passwords carry much of the mass, so an
online attacker's first guesses pay off disproportionately. A fitted law also
predicts the success of :math:`\beta` guesses from a small sample.

*Implementation:* :func:`cybersecuritykit.auth.systems.zipf.zipf_fit` fits the
law with the same least squares and cut-off. The corpora are synthetic, drawn
with a known Zipf exponent, so the fit can be checked against the truth.

*References:* D. Wang, H. Cheng, P. Wang, X. Huang and G. Jian, "Zipf's law in
passwords", *IEEE Transactions on Information Forensics and Security* 12(11),
2776–2791 (2017). `DOI <https://doi.org/10.1109/TIFS.2017.2721359>`__.

.. minigallery:: ../../examples/auth/metrics/plot_09_wang_zipf_law.py

2019 -- WebAuthn origin binding against phishing
------------------------------------------------

One-time codes stop replay a day later but not relay a second later: a
phishing page that forwards the code at once logs in as the user. WebAuthn,
a W3C Recommendation since March 2019, gives every site its own key pair
scoped to a relying-party ID. The browser, not the user, writes the origin it
sees into the data the authenticator signs:

.. math::

   \sigma = \mathrm{Sign}_{sk}\big(H(\text{rpId}) \,\|\,
   H(\text{origin} \,\|\, \text{challenge})\big).

The browser refuses an RP ID that is not the page's own domain or a parent of
it, and the site rejects an assertion whose origin is not its own. A
lookalike domain can neither obtain an assertion for the real site nor relay
one.

*Implementation:* :func:`cybersecuritykit.auth.systems.webauthn.webauthn_register`,
:func:`cybersecuritykit.auth.systems.webauthn.webauthn_get`,
:func:`cybersecuritykit.auth.systems.webauthn.webauthn_verify` and
:func:`cybersecuritykit.auth.systems.webauthn.phishing_campaign`. The toy signs
with the small RSA of :mod:`cybersecuritykit.auth.utils.rsa` and keeps only
the origin and RP ID checks: there is no CBOR, attestation or signature
counter, and every host is under ``.test``.

*References:* W3C, "Web Authentication: an API for accessing public key
credentials, Level 1", W3C Recommendation, 4 March 2019.
`Link <https://www.w3.org/TR/2019/REC-webauthn-1-20190304/>`__.

.. minigallery:: ../../examples/auth/challenge/plot_15_webauthn_origin_binding.py
