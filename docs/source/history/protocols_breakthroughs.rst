Security protocols: breakthroughs
=================================

.. include:: /_generated/nav/protocols.rst

.. epigraph::

   "Security protocols are three-line programs that people still manage to
   get wrong."
   -- Roger Needham, as quoted by Ross Anderson in *Security Engineering*

A security protocol is a short exchange of messages that is meant to leave
two parties sharing a fresh key and knowing who holds the other copy. The
messages are few and the cryptography is assumed perfect, yet almost every
protocol on this page was broken: by replaying an old message, by
reflecting a challenge back at its sender, by deleting an option from a
negotiation, or by asking a server whether a ciphertext decrypts. Each
breakthrough is either one of those attacks or a way to rule a whole class
of them out: a model of the attacker, a logic, a definition, or a design
proved secure before it shipped.

This chronology traces the ideas behind :mod:`cybersecuritykit.protocols`,
from Diffie-Hellman in 1976 to TLS 1.3 in 2018. Every run is a simulated
transcript between named parties (A and B, a server S, Mallory M or the
intruder I) on toy key sizes of 32 to 128 bits, so the attacks finish in
seconds and nothing touches a network. Each entry states the problem, gives
the mechanism and its key equation, and links the code and a gallery example
that reproduce it. Topics shared with blockchainkit, the mathematics of
Diffie-Hellman, RSA and HMAC, are taught there in full and only summarized
here.

.. contents:: Timeline
   :local:
   :depth: 1

1976 -- Diffie-Hellman and the man in the middle
------------------------------------------------

Until 1976 two parties who wanted to talk privately first had to share a
key through a courier. Whitfield Diffie and Martin Hellman showed how to
agree on one over a channel everybody reads. Both know a prime :math:`p` and
a generator :math:`g`; each picks a secret exponent and publishes a power of
:math:`g`, and both end with the same value:

.. math::

   A \to B: g^a \bmod p, \qquad B \to A: g^b \bmod p, \qquad
   K = (g^b)^a = (g^a)^b = g^{ab} \bmod p.

An eavesdropper sees :math:`g^a` and :math:`g^b` and must solve a discrete
logarithm. An *active* attacker has an easier route. Mallory answers Alice
with :math:`g^m` and Bob with :math:`g^{m'}`, runs one exchange with each,
and relays every message after decrypting and re-encrypting it. Neither side
can tell, because nothing in the exchange says *whose* public value it is.
The lesson set the agenda for every protocol that followed: key agreement
needs authentication. Signing each public value is the first fix; the
mathematics of the exchange is taught in `blockchainkit's Diffie-Hellman
entry
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#diffie-hellman-agreeing-on-a-secret-over-a-public-channel>`__.

*Implementation:* :func:`cybersecuritykit.protocols.systems.diffie_hellman.dh_mitm`
runs the attack with and without signed public values, and
:func:`cybersecuritykit.protocols.systems.diffie_hellman.discrete_log` is the
eavesdropper's baby-step giant-step search; the groups are toy safe primes of
16 to 64 bits, where real ones have 2048 bits or more.

*References:* W. Diffie and M. E. Hellman, "New directions in cryptography",
*IEEE Transactions on Information Theory* 22(6), 644–654 (1976). `DOI
<https://doi.org/10.1109/TIT.1976.1055638>`__.

.. minigallery:: ../../examples/protocols/key_exchange/plot_01_diffie_hellman_mitm.py

1978 -- Needham-Schroeder: a key server for the network
-------------------------------------------------------

With :math:`n` users, pairwise keys need :math:`n(n-1)/2` couriers. Roger
Needham and Michael Schroeder proposed a trusted server S that shares one
long-term key with each user and mints a fresh session key on request. Alice
names Bob and a nonce; S returns the key sealed for her, together with a
*ticket* sealed for Bob; Bob proves the key works with a nonce handshake:

.. math::

   \begin{aligned}
   A \to S &: A, B, N_a \\
   S \to A &: \{N_a, B, K_{ab}, \{K_{ab}, A\}_{K_{bs}}\}_{K_{as}} \\
   A \to B &: \{K_{ab}, A\}_{K_{bs}} \\
   B \to A &: \{N_b\}_{K_{ab}}, \qquad A \to B: \{N_b - 1\}_{K_{ab}}.
   \end{aligned}

The same paper gave a public-key variant. Both became the template for key
distribution, and both turned out to have flaws that took years to find
(the 1981 and 1995 entries).

*Implementation:* :func:`cybersecuritykit.protocols.systems.needham_schroeder.needham_schroeder`
runs the symmetric protocol and returns the transcript and the session key;
encryption is the package's authenticated toy box
(:func:`cybersecuritykit.protocols.utils.symmetric.seal_box`), an HMAC
keystream where the 1978 design assumed an ideal cipher.

*References:* R. M. Needham and M. D. Schroeder, "Using encryption for
authentication in large networks of computers", *Communications of the ACM*
21(12), 993–999 (1978). `DOI <https://doi.org/10.1145/359657.359659>`__.

.. minigallery:: ../../examples/protocols/authentication/plot_01_needham_schroeder.py

1981 -- Denning and Sacco: replaying an old session key
-------------------------------------------------------

Bob accepts the ticket :math:`\{K_{ab}, A\}_{K_{bs}}` because it is sealed
under his key, but nothing in it says *when* S made it. Dorothy Denning and
Giovanni Sacco pointed out that an attacker who once learns an old session
key, by theft or cryptanalysis long after the fact, can replay its ticket,
answer Bob's nonce challenge and pass as Alice forever. Their fix puts a
timestamp in the ticket and has Bob accept only recent ones:

.. math::

   A \to B: \{K_{ab}, A, T\}_{K_{bs}}, \qquad
   \text{accept iff } |\mathit{clock}_B - T| \le \Delta t_1 + \Delta t_2.

The window trades security for synchronization: it must cover clock drift
and network delay, and a replay inside it still succeeds. Timestamps became
the freshness mechanism of Kerberos.

*Implementation:* :func:`cybersecuritykit.protocols.systems.needham_schroeder.denning_sacco_replay`
replays the ticket of an old
:func:`~cybersecuritykit.protocols.systems.needham_schroeder.needham_schroeder`
run, with or without ``timestamps=True``, at Bob's clock ``now`` against an
acceptance ``window``; clocks are integer seconds and the drift and network
delay are folded into the caller's choice of ``now``.

*References:* D. E. Denning and G. M. Sacco, "Timestamps in key distribution
protocols", *Communications of the ACM* 24(8), 533–536 (1981). `DOI
<https://doi.org/10.1145/358722.358740>`__.

.. minigallery:: ../../examples/protocols/authentication/plot_02_denning_sacco.py

1983 -- Dolev and Yao: the attacker who owns the network
--------------------------------------------------------

To prove a protocol secure, one first has to say what the attacker can do.
Danny Dolev and Andrew Yao gave the answer still used today. The attacker
reads, deletes and injects every message, and can be a legitimate user too,
but treats cryptography as perfect: it can only take messages apart and put
them together. Its knowledge is the closure of what it has seen under
symbolic rules:

.. math::

   \frac{(X, Y)}{X \quad Y} \qquad
   \frac{\{X\}_{pk(B)} \quad sk(B)}{X} \qquad
   \frac{X \quad Y}{(X, Y)} \qquad
   \frac{X \quad pk(B)}{\{X\}_{pk(B)}}.

A secret leaks exactly when it lies in that closure. The model turned
protocol security into a question about term rewriting, which is what made
the automatic tools of the 1990s possible.

*Implementation:* :func:`cybersecuritykit.protocols.systems.dolev_yao.dolev_yao`
saturates a knowledge set under decomposition and records each step, and
:func:`cybersecuritykit.protocols.systems.dolev_yao.dolev_yao_derivable`
decides whether a term can be built; messages are small symbolic terms with
public-key, symmetric and pairing operators, where Dolev and Yao also treated
cascades of operators algebraically.

*References:* D. Dolev and A. C. Yao, "On the security of public key
protocols", *IEEE Transactions on Information Theory* 29(2), 198–208 (1983).
`DOI <https://doi.org/10.1109/TIT.1983.1056650>`__.

.. minigallery:: ../../examples/protocols/formal_analysis/plot_01_dolev_yao.py

1988 -- Kerberos: tickets, authenticators and clocks
----------------------------------------------------

MIT's Project Athena needed thousands of students to log in once and then
use mail, file and print servers without typing a password to each. Kerberos
turned Needham-Schroeder with Denning-Sacco timestamps into a working
system. An authentication server (AS) gives the user a ticket-granting ticket
(TGT) sealed under a key derived from the password; a ticket-granting server
(TGS) exchanges the TGT for service tickets; every request carries a fresh
*authenticator*:

.. math::

   C \to V: \{C, K_{c,v}, t_{\mathrm{exp}}\}_{K_v}, \;
   \{C, t\}_{K_{c,v}}, \qquad
   \text{accept iff } t < t_{\mathrm{exp}},\;
   |t - \mathit{clock}_V| \le \text{skew},\; (C, t) \text{ unseen}.

The service rejects expired tickets, skewed clocks and replayed
authenticators. Kerberos 5 is the login protocol of every Windows domain.
Its weak point is the first message: the TGT reply is sealed under a
password-derived key, so a recorded reply allows offline password guessing
(the problem EKE addresses in the 1992 entry).

*Implementation:* :func:`cybersecuritykit.protocols.systems.kerberos.kerberos_login`
runs the AS and TGS exchanges and
:func:`cybersecuritykit.protocols.systems.kerberos.kerberos_serve` applies the
three checks to each authenticator; there are no cross-realm referrals,
encryption types or pre-authentication, and the password-to-key step is one
HKDF call, where real Kerberos uses a slow string-to-key function.

*References:* J. G. Steiner, C. Neuman and J. I. Schiller, "Kerberos: an
authentication service for open network systems", *Proceedings of the
USENIX Winter Conference*, 191–202 (1988).

.. minigallery:: ../../examples/protocols/authentication/plot_03_kerberos.py

1989 -- BAN logic: reasoning about belief
-----------------------------------------

Michael Burrows, Martín Abadi and Roger Needham asked a different question
from Dolev and Yao: not "what can the attacker learn?" but "what is each
party entitled to *believe* at the end?" Their logic annotates a protocol
with initial assumptions and derives beliefs with a handful of rules, among
them message meaning and nonce verification:

.. math::

   \frac{P \mid\equiv P \overset{K}{\leftrightarrow} Q \quad
         P \triangleleft \{X\}_K}
        {P \mid\equiv Q \mid\sim X}
   \qquad
   \frac{P \mid\equiv \#(X) \quad P \mid\equiv Q \mid\sim X}
        {P \mid\equiv Q \mid\equiv X}.

A goal that cannot be derived points at a missing assumption. Applied to
Needham-Schroeder, the analysis showed at once that Bob can never conclude
the session key is fresh, which is the Denning-Sacco flaw found eight years
earlier by hand. BAN logic was the first widely used formal method for
protocols; its informal semantics later drew criticism, but its habit of
writing down every assumption stuck.

*Implementation:* :func:`cybersecuritykit.protocols.systems.ban.ban_analyze`
forward-chains the message-meaning, nonce-verification, jurisdiction and
decomposition rules to a fixed point and reports which goals were reached;
the idealization step that turns concrete messages into formulas is left to
the caller, as in the paper.

*References:* M. Burrows, M. Abadi and R. Needham, "A logic of
authentication", *Proceedings of the Royal Society of London A* 426,
233–271 (1989). `DOI <https://doi.org/10.1098/rspa.1989.0125>`__.

.. minigallery:: ../../examples/protocols/formal_analysis/plot_02_ban_logic.py

1992 -- Encrypted Key Exchange: passwords that resist offline guessing
----------------------------------------------------------------------

Users choose passwords from a small dictionary. If a protocol sends anything
that a password guess can be checked against, such as a challenge and its
keyed response, an eavesdropper who records one run can test every word
offline. Steven Bellovin and Michael Merritt's Encrypted Key Exchange masks
the Diffie-Hellman values with the password instead:

.. math::

   A \to B: P(g^a), \qquad B \to A: P(g^b), \qquad K = g^{ab}.

A wrong guess unmasks to another random-looking group element, and testing
it would require :math:`g^{ab}`, which the eavesdropper cannot compute. The
transcript rules no guess out, and the attacker is reduced to online guessing,
which the server can throttle. EKE started the field of password-authenticated
key exchange (PAKE), whose descendants include SRP, SPAKE2 and OPAQUE.

*Implementation:* :func:`cybersecuritykit.protocols.systems.eke.eke_exchange`
runs the exchange and
:func:`cybersecuritykit.protocols.systems.eke.dictionary_attack` tests a
dictionary against a recorded run of EKE or of plain challenge-response; the
mask multiplies by a password-derived group element in a toy group, where
the paper used a symmetric cipher keyed with the password.

*References:* S. M. Bellovin and M. Merritt, "Encrypted key exchange:
password-based protocols secure against dictionary attacks", *IEEE Symposium
on Security and Privacy*, 72–84 (1992). `DOI
<https://doi.org/10.1109/RISP.1992.213269>`__.

.. minigallery:: ../../examples/protocols/passwords/plot_01_eke.py

1993 -- Bellare and Rogaway: matching conversations
---------------------------------------------------

Logics and symbolic models could miss attacks, and "the protocol is secure"
had no precise meaning. Mihir Bellare and Phillip Rogaway gave one in the
style of modern cryptography. The attacker controls many concurrent sessions
of every party; a protocol is a secure mutual authentication if, whenever a
party accepts, some session of its claimed peer has a *matching
conversation* with it, and the probability of anything else is negligible:

.. math::

   \Pr\bigl[\exists\, \Pi^s_{A,B} \text{ accepts} \;\wedge\;
   \nexists\, \Pi^t_{B,A} \text{ matching it}\bigr] \le \varepsilon(k).

The definition exposes the reflection attack on a symmetric challenge-response
protocol: Mallory opens a second session with Alice and sends her own
challenge back, so Alice answers it for him and accepts with no session of
Bob behind it. Putting the sender's name under the MAC,
:math:`\mathrm{MAC}_K(B, N_a)`, removes the attack, and the proof shows
nothing else remains. The MAC itself is the HMAC taught in `blockchainkit's
HMAC entry
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#hmac-keyed-hashing-done-right>`__.

*Implementation:* :func:`cybersecuritykit.protocols.systems.bellare_rogaway.reflection_attack`
runs the reflection with and without the sender's name under the MAC and
checks for a matching conversation; it is one concrete attacker against a
fixed protocol, where the definition quantifies over every polynomial-time
attacker.

*References:* M. Bellare and P. Rogaway, "Entity authentication and key
distribution", *Advances in Cryptology – CRYPTO '93*, LNCS 773, 232–249
(1994). `DOI <https://doi.org/10.1007/3-540-48329-2_21>`__.

.. minigallery:: ../../examples/protocols/authentication/plot_04_bellare_rogaway.py

1995 -- Lowe's attack on Needham-Schroeder public key
-----------------------------------------------------

The public-key Needham-Schroeder protocol had stood for seventeen years and
had been "proved" correct in BAN logic. Gavin Lowe encoded it for the FDR
model checker with a Dolev-Yao intruder, and the search returned an attack.
If Alice starts a run with a dishonest I, I can re-encrypt her messages for
Bob, so that Bob believes he is talking to Alice and I learns both nonces:

.. math::

   \begin{aligned}
   A \to I &: \{N_a, A\}_{pk(I)}, & I(A) \to B &: \{N_a, A\}_{pk(B)}, \\
   B \to A &: \{N_a, N_b\}_{pk(A)}, & A \to I &: \{N_b\}_{pk(I)}.
   \end{aligned}

Lowe's fix adds the responder's name to message 2,
:math:`\{N_a, N_b, B\}_{pk(A)}`, and the checker then finds no attack. The
result showed that automatic search finds what hand proofs miss, and model
checkers and later ProVerif and Tamarin became standard protocol tools.

*Implementation:* :func:`cybersecuritykit.protocols.systems.model_checking.lowe_attack`
replays the attack trace and
:func:`cybersecuritykit.protocols.systems.model_checking.model_check` is a
breadth-first search over a single initiator, a single responder and the
intruder; it explores a few dozen states, where FDR checked a CSP model with
bounded runs of every role.

*References:* G. Lowe, "An attack on the Needham-Schroeder public-key
authentication protocol", *Information Processing Letters* 56(3), 131–133
(1995). `DOI <https://doi.org/10.1016/0020-0190(95)00144-2>`__.

.. minigallery:: ../../examples/protocols/formal_analysis/plot_03_lowe_attack.py

1996 -- SSL 3.0: authenticating the negotiation
-----------------------------------------------

SSL 2.0 let the client and server agree on a cipher suite in the clear and
never checked the agreement afterwards. A man in the middle could strike the
strong suites from the ClientHello, and both sides would settle on 40-bit
export encryption. SSL 3.0, designed by Paul Kocher with Alan Freier and
Philip Karlton, ends the handshake with *Finished* messages: a MAC under the
new master secret over every handshake message so far.

.. math::

   \mathit{Finished} = \mathrm{MAC}_{\mathit{master}}
   \bigl(\mathit{ClientHello} \,\|\, \mathit{ServerHello} \,\|\, \cdots\bigr).

A rollback changes the transcript the two sides hash, so the Finished
values disagree and the handshake fails. David Wagner and Bruce Schneier's
analysis that year confirmed the defence and flagged the remaining gaps.
Binding the negotiation to the transcript became a rule of protocol design,
and every downgrade attack since has found a way around it.

*Implementation:* :func:`cybersecuritykit.protocols.systems.negotiation.ssl_negotiate`
runs a suite negotiation with and without a rollback attacker for
``version=2`` and ``version=3``; the suites are names from
:data:`~cybersecuritykit.protocols.systems.negotiation.CIPHER_SUITES` with no
record encryption, and the Finished MAC is HMAC-SHA256 where SSL 3.0 used its
own MD5/SHA-1 construction.

*References:* D. Wagner and B. Schneier, "Analysis of the SSL 3.0 protocol",
*Proceedings of the 2nd USENIX Workshop on Electronic Commerce*, 29–40
(1996).

.. minigallery:: ../../examples/protocols/tls/plot_01_ssl3_downgrade.py

1998 -- Bleichenbacher's padding oracle
---------------------------------------

SSL sent the premaster secret encrypted with textbook RSA after PKCS #1 v1.5
padding, which starts with the bytes ``00 02``. Servers that answered a
badly padded ciphertext differently from a good one leaked one bit: whether
the plaintext lies in :math:`[2B, 3B)` with :math:`B = 2^{8(k-2)}`. Daniel
Bleichenbacher showed that this bit is enough. Because RSA is multiplicative,
the attacker can ask about :math:`s \cdot m` without knowing :math:`m`:

.. math::

   c' = c \cdot s^e \bmod n, \qquad
   \mathit{conforming}(c') \implies 2B \le s\,m - r\,n < 3B,

and each conforming :math:`s` narrows the interval that holds :math:`m`
until one value is left. About a million queries decrypt a 1024-bit
ciphertext. TLS answered by making servers behave identically on bad
padding, a defence that ROBOT (2017) found many servers still got wrong.
Textbook RSA itself is taught in `blockchainkit's RSA entry
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#rsa-and-the-public-trapdoor>`__.

*Implementation:* :func:`cybersecuritykit.protocols.systems.rsa.bleichenbacher_attack`
runs the full attack against a padding oracle built from
:func:`cybersecuritykit.protocols.systems.rsa.pkcs1_conforming`; keys are
96- to 128-bit, so the attack needs thousands of queries rather than a
million, and the oracle is a local function rather than a server.

*References:* D. Bleichenbacher, "Chosen ciphertext attacks against
protocols based on the RSA encryption standard PKCS #1", *Advances in
Cryptology – CRYPTO '98*, LNCS 1462, 1–12 (1998). `DOI
<https://doi.org/10.1007/BFb0055716>`__.

.. minigallery:: ../../examples/protocols/tls/plot_02_bleichenbacher.py

2003 -- SIGMA: binding identities to keys
-----------------------------------------

Signing the Diffie-Hellman values stops Mallory from replacing them, but it
does not say *with whom* the key is shared. In the identity-misbinding attack
of Diffie, van Oorschot and Wiener, an insider M replaces Alice's signature
with her own; Bob shares a key with Alice but believes it is M's, and credits
M with everything Alice sends. Hugo Krawczyk's SIGMA ("SIGn-and-MAc") adds a
MAC of the sender's own identity under a key derived from the shared secret:

.. math::

   A \to B: A,\; \mathrm{sig}_A(g^y, g^x),\; \mathrm{MAC}_{K_m}(A),
   \qquad K_m = \mathrm{KDF}(g^{xy}).

M can sign her name but cannot MAC it under a key she does not know.
SIGMA came with a proof in the Canetti-Krawczyk model and is the basis of
IKEv2 and of the TLS 1.3 handshake.

*Implementation:* :func:`cybersecuritykit.protocols.systems.sigma.signed_dh`
runs signed Diffie-Hellman with ``sigma=False`` or ``sigma=True`` against a
misbinding insider; signatures are toy RSA and the groups are toy safe
primes, and the identity-protection variants of the paper are not modelled.

*References:* H. Krawczyk, "SIGMA: the 'SIGn-and-MAc' approach to
authenticated Diffie-Hellman and its use in the IKE protocols", *Advances in
Cryptology – CRYPTO 2003*, LNCS 2729, 400–425 (2003). `DOI
<https://doi.org/10.1007/978-3-540-45146-4_24>`__.

.. minigallery:: ../../examples/protocols/key_exchange/plot_02_sigma.py

2009 -- TLS renegotiation: splicing a request
---------------------------------------------

TLS lets either side renegotiate, running a new handshake inside an existing
connection, for example to ask for a client certificate. Marsh Ray and Steve
Dispensa noticed that nothing tied the new handshake to the old one. Mallory
opens a connection, sends the start of a request, then forwards the victim's
initial handshake through her encrypted connection. The server sees a
renegotiation and credits Mallory's prefix together with the victim's request
to the victim's credentials:

.. math::

   \mathit{server\ stream} = \underbrace{\texttt{GET /transfer?to=mallory}\ldots
   \texttt{X-Ignore: }}_{\text{Mallory}} \,\|\,
   \underbrace{\texttt{GET /transfer?to=bob}\ldots\texttt{Cookie}}_{\text{victim}}.

RFC 5746 binds each handshake to the previous one: the
``renegotiation_info`` extension carries the client's last ``verify_data``.
The server expects Mallory's value, sees the victim's empty one and aborts.

*Implementation:* :func:`cybersecuritykit.protocols.systems.renegotiation.tls_renegotiation`
runs the splice with ``secure_renegotiation`` off and on; HTTP requests are
fixed byte strings and the TLS records are not encrypted, so only the
handshake binding is modelled.

*References:* E. Rescorla, M. Ray, S. Dispensa and N. Oskov, "Transport
Layer Security (TLS) renegotiation indication extension", RFC 5746 (2010).
`DOI <https://doi.org/10.17487/RFC5746>`__.

.. minigallery:: ../../examples/protocols/tls/plot_03_renegotiation.py

2015 -- FREAK and Logjam: export-grade cryptography returns
-----------------------------------------------------------

1990s US export rules limited cryptography sold abroad to 512-bit RSA and
Diffie-Hellman, and servers kept accepting those suites long after the rules
went away. FREAK (Beurdouche et al.) found clients that accepted export RSA
keys they had never asked for. Logjam (Adrian et al.) attacked Diffie-Hellman:
a man in the middle asks the server for ``DHE_EXPORT``, and because the
server's signature does not cover the chosen suite, the client accepts the
512-bit group as ordinary DHE. A discrete logarithm in that group, with most
of the work precomputed once per prime, gives the attacker the master secret
in time to forge both Finished messages:

.. math::

   \text{cost}(\log_g y) \approx \sqrt{q} \text{ (generic)}, \qquad
   L_p\bigl[\tfrac{1}{3}, 1.923\bigr] \text{ (number field sieve)}.

The fixes were to remove export suites, reject groups below 1024 bits, and
ultimately TLS 1.3's signature over the whole transcript.

*Implementation:* :func:`cybersecuritykit.protocols.systems.negotiation.logjam_attack`
downgrades the handshake, solves the discrete logarithm with
:func:`cybersecuritykit.protocols.systems.diffie_hellman.discrete_log` and
forges the Finished messages, or aborts when the client sets
``min_group_bits``; export groups are 16 to 40 bits, so baby-step giant-step
stands in for the number field sieve.

*References:* D. Adrian et al., "Imperfect forward secrecy: how
Diffie-Hellman fails in practice", *ACM CCS 2015*, 5–17 (2015). `DOI
<https://doi.org/10.1145/2810103.2813707>`__. B. Beurdouche et al., "A messy
state of the union: taming the composite state machines of TLS", *IEEE
Symposium on Security and Privacy*, 535–552 (2015). `DOI
<https://doi.org/10.1109/SP.2015.39>`__.

.. minigallery:: ../../examples/protocols/tls/plot_04_logjam.py

2016 -- Signal: X3DH and the double ratchet
-------------------------------------------

Instant messages are sent to phones that are often offline, and phones get
lost and seized. Moxie Marlinspike and Trevor Perrin's Signal protocol
answers both. X3DH lets Alice start a conversation with an offline Bob from
the prekeys he published, combining three or four Diffie-Hellman values that
authenticate both identities and give forward secrecy. The double ratchet
then derives a new key for every message. A hash chain makes old keys
unrecoverable, and a fresh Diffie-Hellman step whenever the conversation
changes direction locks out an attacker who copied the state:

.. math::

   SK = \mathrm{KDF}\bigl(DH(IK_A, SPK_B) \,\|\, DH(EK_A, IK_B) \,\|\,
   DH(EK_A, SPK_B) \,\|\, DH(EK_A, OPK_B)\bigr), \qquad
   (CK', MK) = \mathrm{HMAC}(CK).

The second property, *post-compromise security*, was new; Cohn-Gordon et al.
gave it a formal proof in 2017. Signal's protocol now protects WhatsApp,
Google Messages and Signal itself.

*Implementation:* :func:`cybersecuritykit.protocols.systems.signal.x3dh`,
:func:`cybersecuritykit.protocols.systems.signal.double_ratchet` and
:func:`cybersecuritykit.protocols.systems.signal.ratchet_compromise`; the
Diffie-Hellman operations run in a toy group where Signal uses X25519, the
signed prekey uses toy RSA where Signal uses XEdDSA, and messages arrive in
order, so skipped message keys are not stored.

*References:* M. Marlinspike and T. Perrin, "The X3DH key agreement
protocol" and "The Double Ratchet algorithm", Signal specifications (2016).
K. Cohn-Gordon et al., "A formal security analysis of the Signal messaging
protocol", *IEEE EuroS&P*, 451–466 (2017). `DOI
<https://doi.org/10.1109/EuroSP.2017.27>`__.

.. minigallery:: ../../examples/protocols/messaging/plot_01_x3dh.py ../../examples/protocols/messaging/plot_02_double_ratchet.py

2017 -- KRACK: reinstalling a key in WPA2
-----------------------------------------

The WPA2 four-way handshake had a machine-checked proof of its key
agreement. Mathy Vanhoef and Frank Piessens attacked something the proof did
not cover, the state machine around it. On message 3 the client installs the
session key and resets its packet number, the nonce of the data cipher. If
message 4 is lost the access point retransmits message 3, and the standard
told the client to install the key again, resetting the nonce. An attacker
who blocks message 4 makes the client reuse keystreams:

.. math::

   c_1 \oplus c_2 = (p_1 \oplus \mathit{KS}_{pn}) \oplus (p_2 \oplus \mathit{KS}_{pn})
   = p_1 \oplus p_2,

so one known plaintext reveals the other. The patch is to ignore a
retransmitted message 3 for a key already installed. KRACK affected every
WPA2 implementation and showed that a proof covers only what its model
contains.

*Implementation:* :func:`cybersecuritykit.protocols.systems.krack.krack_attack`
runs the handshake, the blocked message 4 and the replayed message 3, and
recovers a frame from the keystream reuse; the cipher is the package's HMAC
counter-mode keystream standing in for CCMP's AES-CTR, and the radio channel
is a list of frames.

*References:* M. Vanhoef and F. Piessens, "Key reinstallation attacks:
forcing nonce reuse in WPA2", *ACM CCS 2017*, 1313–1328 (2017). `DOI
<https://doi.org/10.1145/3133956.3134027>`__.

.. minigallery:: ../../examples/protocols/wireless/plot_01_krack.py

2018 -- TLS 1.3: a handshake designed with its proofs
-----------------------------------------------------

After two decades of downgrade, renegotiation and oracle attacks, the IETF
redesigned TLS together with the researchers who analysed it. TLS 1.3 drops
RSA key transport, renegotiation and every non-AEAD cipher; it runs one
Diffie-Hellman exchange in the first round trip; and the server signs the
hash of the whole transcript, SIGMA-style, so a man in the middle who swaps
the key share or deletes options is caught:

.. math::

   \mathit{CertificateVerify} = \mathrm{sig}_S\bigl(H(\mathit{ClientHello}
   \,\|\, \cdots \,\|\, \mathit{Certificate})\bigr).

A server pushed to an older version writes ``DOWNGRD`` into the last bytes
of its signed random, and a TLS 1.3 client that sees it aborts. The design
was checked in Tamarin, ProVerif and computational models before RFC 8446
was published, and it is the first widely deployed protocol built that way.

*Implementation:* :func:`cybersecuritykit.protocols.systems.tls13.tls13_handshake`
runs the handshake against the attackers in
:data:`~cybersecuritykit.protocols.systems.tls13.TLS13_ATTACKS`; the group is
a toy safe prime, the certificate key is toy RSA, the record layer and PSK
resumption are not modelled, and the key schedule keeps only the handshake and
application secrets.

*References:* E. Rescorla, "The Transport Layer Security (TLS) protocol
version 1.3", RFC 8446 (2018). `DOI <https://doi.org/10.17487/RFC8446>`__.

.. minigallery:: ../../examples/protocols/tls/plot_05_tls13.py
