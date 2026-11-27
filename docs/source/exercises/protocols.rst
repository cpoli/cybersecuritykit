Exercises: cybersecuritykit.protocols
=====================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work.

1. Diffie-Hellman by hand
-------------------------

From :doc:`/api/gallery/protocols/key_exchange/plot_01_diffie_hellman_mitm`.
With the toy group ``DHGroup(23, 11, 5)``, Alice picks 6 and Bob picks 15.
Compute the shared secret by hand and check it with
:func:`~cybersecuritykit.protocols.systems.diffie_hellman.dh_shared_secret`.

.. dropdown:: Solution

   .. doctest::

      >>> group = csk.protocols.DHGroup(23, 11, 5)
      >>> alice = csk.protocols.DHKeyPair(group, 6, pow(5, 6, 23))
      >>> bob = csk.protocols.DHKeyPair(group, 15, pow(5, 15, 23))
      >>> alice.public, bob.public
      (8, 19)
      >>> csk.protocols.dh_shared_secret(alice, bob.public)
      2
      >>> csk.protocols.dh_shared_secret(bob, alice.public)
      2

   Alice publishes :math:`5^6 \bmod 23 = 8` and Bob :math:`5^{15} \bmod 23 =
   19`. Alice computes :math:`19^6 \bmod 23` and Bob :math:`8^{15} \bmod 23`;
   both equal :math:`5^{90} \bmod 23 = 2`. With 23 elements an eavesdropper
   finds either exponent by trying them all, which is why real groups have
   thousands of bits.

2. SIGMA: honest runs cannot tell the variants apart
----------------------------------------------------

From :doc:`/api/gallery/protocols/key_exchange/plot_02_sigma`. Compare the
honest runs of both variants (``attacker=False``). Do they agree on the
peers? What does that say about testing a protocol only against honest runs?

.. dropdown:: Solution

   .. doctest::

      >>> for sigma in (False, True):
      ...     run = csk.protocols.signed_dh(sigma=sigma, attacker=False, seed=1)
      ...     print(sigma, run.alice_peer, run.bob_peer, run.keys_match, run.misbinding)
      False B A True False
      True B A True False

   Both variants agree: Alice thinks she talks to B, Bob to A, the keys match
   and nothing is misbound. The weakness of plain signed Diffie-Hellman only
   shows when an insider rewrites a message, so a test suite of honest runs
   would pass both. Protocol security is a statement about every attacker,
   which is why it needs an attacker model and a proof, not functional tests.

3. Needham-Schroeder: what changes between runs
-----------------------------------------------

From :doc:`/api/gallery/protocols/authentication/plot_01_needham_schroeder`.
Run the protocol with two different seeds. Which fields of the result
change, and which messages in the transcript stay the same?

.. dropdown:: Solution

   .. doctest::

      >>> one = csk.protocols.needham_schroeder(seed=1)
      >>> two = csk.protocols.needham_schroeder(seed=2)
      >>> [m.label for m in one.transcript] == [m.label for m in two.transcript]
      True
      >>> one.session_key == two.session_key
      False

   The message *structure* is the same in every run: the same five steps,
   with the same senders and fields. What changes are the values, the nonces
   and above all the session key, which the server draws fresh each time.
   That structure is exactly what an attacker exploits: an old ticket looks
   like a new one, and Bob has nothing to tell them apart.

4. Denning-Sacco: a ten-second window
-------------------------------------

From :doc:`/api/gallery/protocols/authentication/plot_02_denning_sacco`.
Shrink the window to 10 seconds. What is the last delay at which the replay
still succeeds, and what does a small window demand of the clocks?

.. dropdown:: Solution

   .. doctest::

      >>> stamped = csk.protocols.needham_schroeder(timestamps=True, seed=1)
      >>> [csk.protocols.denning_sacco_replay(stamped, now=d, window=10).accepted
      ...  for d in (9, 10, 11)]
      [True, True, False]

   A replay is accepted up to a delay of 10 seconds and rejected from 11 on.
   A small window shrinks the time an attacker has to use a stolen key, but
   every honest message must also arrive within it, so the clocks of the
   server and of every principal must agree to within a few seconds. That
   is why Kerberos depends on synchronized clocks, and why clock attacks are
   a real concern for it.

5. Kerberos: guessing passwords from the AS reply
-------------------------------------------------

From :doc:`/api/gallery/protocols/authentication/plot_03_kerberos`. Kerberos
4 derived the user's key from the password alone. Why does that let an
eavesdropper on the AS exchange guess passwords offline, and which example
in this gallery shows a protocol that does not?

.. dropdown:: Solution

   .. doctest::

      >>> words = ["password", "letmein", "correct horse", "dragon"]
      >>> csk.protocols.dictionary_attack(words, "correct horse").recovered
      'correct horse'
      >>> csk.protocols.dictionary_attack(words, "correct horse", protocol="eke").recovered is None
      True

   The AS reply is sealed under :math:`K_c = f(\text{password})` and has a
   known structure. An eavesdropper who records it derives :math:`f(w)` for
   each dictionary word :math:`w` and stops when the reply opens, with no
   further contact with the server. The challenge-response login in the
   first call fails the same way. The :doc:`EKE example
   </api/gallery/protocols/passwords/plot_01_eke>` masks the exchange so
   that no guess can be checked offline: the second call is left with every
   candidate. Kerberos 5 added pre-authentication and, later, PAKE-based
   variants for the same reason.

6. Bellare-Rogaway: the honest run
----------------------------------

From :doc:`/api/gallery/protocols/authentication/plot_04_bellare_rogaway`.
Run the attack against the unbound protocol with ``attacker=False``. Is the
honest run a matching conversation? Explain why passing honest runs says
nothing about the definition.

.. dropdown:: Solution

   .. doctest::

      >>> honest = csk.protocols.reflection_attack(attacker=False)
      >>> honest.accepted, honest.matching
      (True, True)

   The honest run is accepted and has a matching conversation with Bob, as
   the definition requires. But the definition quantifies over all
   attackers running any number of concurrent sessions; one honest run is a
   single case where the attacker does nothing. The reflection attack needs
   a second, concurrent session with Alice, which an honest test never opens.

7. Dolev-Yao: when a key leaks
------------------------------

From :doc:`/api/gallery/protocols/formal_analysis/plot_01_dolev_yao`. Give
the outsider Bob's private key as well. Does she now derive ``Na``? What
does that say about the model's assumption that keys stay secret?

.. dropdown:: Solution

   .. doctest::

      >>> Atom, Enc = csk.protocols.Atom, csk.protocols.Encrypted
      >>> Pk, Sk = csk.protocols.PublicKey, csk.protocols.PrivateKey
      >>> seen = {Enc(csk.protocols.pair(Atom("Na"), Atom("A")), Pk("B")), Pk("B"), Sk("I")}
      >>> csk.protocols.dolev_yao_derivable(seen | {Sk("B")}, Atom("Na"))
      True

   With :math:`sk(B)` the outsider decrypts the message and splits the pair,
   so ``Na`` is derivable. The Dolev-Yao model treats cryptography as perfect
   and keys of honest parties as secret; its guarantees say nothing once a
   key is stolen. Properties such as forward secrecy, in the Signal entries,
   are about exactly that case.

8. BAN logic: the freshness assumption
--------------------------------------

From :doc:`/api/gallery/protocols/formal_analysis/plot_02_ban_logic`. Keep
the timestamp in the ticket but drop the assumption that Bob believes ``T``
is fresh. Is the goal derived? Which real-world requirement does that
assumption stand for?

.. dropdown:: Solution

   .. doctest::

      >>> p = csk.protocols
      >>> session = p.ban_key("A", "B", "Kab")
      >>> assumptions = [
      ...     p.ban_believes("B", p.ban_key("B", "S", "Kbs")),
      ...     p.ban_believes("B", p.ban_controls("S", session)),
      ...     p.ban_sees("B", p.ban_encrypted(p.ban_and("T", session), "Kbs")),
      ... ]
      >>> p.ban_analyze(assumptions, [p.ban_believes("B", session)]).achieved
      (False,)

   Without :math:`B \mid\equiv \#(T)` Bob learns that S once said the key,
   but nonce verification cannot fire, so he cannot conclude that S
   believes it *now*. A timestamp is only as good as Bob's reason to trust
   it is recent: the assumption stands for synchronized clocks and a check
   of :math:`T` against Bob's own clock.

9. Lowe's attack: the model checker's shorter trace
---------------------------------------------------

From :doc:`/api/gallery/protocols/formal_analysis/plot_03_lowe_attack`.
Compare the trace the model checker found with the hand-written attack.
Which messages are missing, and why does a shorter trace already break the
protocol?

.. dropdown:: Solution

   .. doctest::

      >>> len(csk.protocols.model_check("nspk").trace)
      5
      >>> len(csk.protocols.lowe_attack().transcript)
      6

   The checker stops as soon as its goal is violated: the intruder knows
   :math:`N_b`, a nonce Bob believes he shares only with Alice. That happens
   after Alice decrypts message 2 and sends :math:`\{N_b\}_{pk(I)}`, before
   I re-encrypts it for Bob. The sixth message, which completes Bob's run,
   is needed for Bob to be fooled about his peer, but the secrecy of
   :math:`N_b` is already gone. Breadth-first search finds the shortest
   violating trace.

10. EKE: a password outside the dictionary
------------------------------------------

From :doc:`/api/gallery/protocols/passwords/plot_01_eke`. Put a password that
is not in the dictionary on the challenge-response login. What does the
attack return, and what does that tell the attacker?

.. dropdown:: Solution

   .. doctest::

      >>> result = csk.protocols.dictionary_attack(["a", "b"], "zzz")
      >>> result.candidates, result.recovered, result.tested
      ((), None, 2)

   No word survives and nothing is recovered. Against challenge-response
   that is still information: the attacker knows for certain that the
   password is not in the dictionary and can move to a larger one, all
   offline. Against EKE every word survives, so the attacker learns nothing.

11. SSL 3.0: a server with only export suites
---------------------------------------------

From :doc:`/api/gallery/protocols/tls/plot_01_ssl3_downgrade`. Configure a
server that supports only export suites and run an honest SSL 3.0 handshake.
Which suite is chosen, and is anything detected? What does that say about
what Finished protects?

.. dropdown:: Solution

   .. doctest::

      >>> run = csk.protocols.ssl_negotiate(
      ...     server_suites=["DHE_RSA_EXPORT_DES40_SHA", "RSA_EXPORT_RC4_40_MD5"],
      ...     attacker=False,
      ... )
      >>> run.chosen, run.downgraded, run.detected
      ('DHE_RSA_EXPORT_DES40_SHA', False, False)

   The handshake settles on a 40-bit export suite and nothing is detected,
   because nothing was tampered with: both sides saw the same messages.
   Finished protects the *integrity* of the negotiation, not its outcome. If
   the configuration itself allows weak suites, they are chosen. The real fix
   for FREAK and Logjam was to remove the export suites from servers.

12. Bleichenbacher: randomized padding
--------------------------------------

From :doc:`/api/gallery/protocols/tls/plot_02_bleichenbacher`. Encrypt the
same message twice with different padding seeds. Do the ciphertexts differ?
Does the attack still recover the message from either?

.. dropdown:: Solution

   .. doctest::

      >>> keys = csk.protocols.rsa_keygen(128, seed=0)
      >>> c1 = csk.protocols.pkcs1_encrypt(keys.public, b"4711", seed=1)
      >>> c2 = csk.protocols.pkcs1_encrypt(keys.public, b"4711", seed=2)
      >>> c1 == c2
      False
      >>> def oracle(c):
      ...     return csk.protocols.pkcs1_conforming(keys.private, c)
      >>> [csk.protocols.bleichenbacher_attack(keys.public, c, oracle).message for c in (c1, c2)]
      [b'4711', b'4711']

   PKCS #1 v1.5 puts random non-zero bytes before the message, so the same
   message gives different ciphertexts, which stops an eavesdropper from
   recognizing repeats. It does nothing against the oracle: the attack
   recovers the whole padded block, random bytes included, and strips the
   padding at the end. Randomized padding is not chosen-ciphertext security.

13. Renegotiation: the patch and the honest client
--------------------------------------------------

From :doc:`/api/gallery/protocols/tls/plot_03_renegotiation`. Run the patched
protocol with no attacker. Does the honest client still connect, and what
does the server receive?

.. dropdown:: Solution

   .. doctest::

      >>> run = csk.protocols.tls_renegotiation(secure_renegotiation=True, attacker=False)
      >>> run.aborted, run.injected
      (False, False)
      >>> run.server_stream.startswith(b"GET /transfer?to=bob")
      True

   The honest client connects and the server receives exactly the victim's
   request. On a first handshake the client's ``renegotiation_info`` is empty,
   which is what the server expects on a new connection. A patch that also
   broke honest clients could not have been deployed, and RFC 5746 was
   designed to keep backward compatibility.

14. Logjam: extrapolating to 512 bits
-------------------------------------

From :doc:`/api/gallery/protocols/tls/plot_04_logjam`. Extrapolate the steps
at 32 bits to a 512-bit export group, assuming the cost grows as
:math:`2^{b/2}`. Why did the real attack need a number field sieve
precomputation instead?

.. dropdown:: Solution

   .. doctest::

      >>> steps_32 = csk.protocols.logjam_attack(export_bits=32).dlog.steps
      >>> steps_32
      70104
      >>> f"{steps_32 * 2 ** ((512 - 32) // 2):.1e}"
      '1.2e+77'

   Baby-step giant-step at 512 bits would take about :math:`10^{77}` steps,
   far beyond any computer. The number field sieve is sub-exponential, and
   most of its work depends only on the prime :math:`p`. Because most servers
   used one of a few standard 512-bit primes, Adrian et al. precomputed for
   those primes once, in about a week, and then solved each individual
   logarithm in about a minute, quickly enough to forge a live handshake.

15. TLS 1.3: fresh secrets per handshake
----------------------------------------

From :doc:`/api/gallery/protocols/tls/plot_05_tls13`. Run the clean handshake
with two seeds. Are the application secrets different? Which TLS 1.3
property does that reflect?

.. dropdown:: Solution

   .. doctest::

      >>> one = csk.protocols.tls13_handshake(seed=1)
      >>> two = csk.protocols.tls13_handshake(seed=2)
      >>> one.client_secret == two.client_secret
      False

   Every TLS 1.3 handshake runs an ephemeral Diffie-Hellman exchange, so each
   session's secrets come from new random exponents. Stealing the server's
   long-term signing key later does not reveal past sessions: TLS 1.3 has
   forward secrecy by default, where TLS 1.2 allowed static RSA key transport.

16. X3DH without a one-time prekey
----------------------------------

From :doc:`/api/gallery/protocols/messaging/plot_01_x3dh`. Run X3DH twice
without a one-time prekey, with the same seed. Do you get the same key? Why
do real servers hand out each one-time prekey only once?

.. dropdown:: Solution

   .. doctest::

      >>> a = csk.protocols.x3dh(one_time_prekey=False, seed=1)
      >>> b = csk.protocols.x3dh(one_time_prekey=False, seed=1)
      >>> a.alice_key == b.alice_key
      True

   Here the same seed fixes every key, including Alice's ephemeral one, so
   the result repeats. In real use Alice's ephemeral key is new each time, but
   Bob's signed prekey is shared by every session that starts while it is
   current. A one-time prekey adds a fourth Diffie-Hellman value that is used
   by one session and then deleted. That limits replays of Alice's first
   message and gives that session forward secrecy even if the signed prekey
   leaks later.

17. Double ratchet: where a compromise hurts most
-------------------------------------------------

From :doc:`/api/gallery/protocols/messaging/plot_02_double_ratchet`. For the
conversation ``"AABBBAAB"`` count the readable messages for every compromise
point. Where does a compromise do the most damage, and why?

.. dropdown:: Solution

   .. doctest::

      >>> [sum(csk.protocols.ratchet_compromise("AABBBAAB", i, seed=1).decryptable)
      ...  for i in range(8)]
      [0, 4, 3, 2, 1, 0, 2, 1]

   A compromise at message 1 reveals the most, four messages: the rest of
   Alice's sending chain and Bob's following chain, which still depends on
   the stolen root state until Alice's next Diffie-Hellman step. A compromise
   right after a change of direction, at messages 0 and 5, reveals nothing,
   because the new key pair is not yet in the state the attacker copies.
   Each Diffie-Hellman step heals the session, so the damage is bounded by
   the length of the current run of messages in one direction.

18. KRACK: reinstalling after one frame
---------------------------------------

From :doc:`/api/gallery/protocols/wireless/plot_01_krack`. Replay message 3
after only one frame (``reinstall_after=1``). Which frames share a keystream,
and can the attacker still use the known first frame?

.. dropdown:: Solution

   .. doctest::

      >>> result = csk.protocols.krack_attack(reinstall_after=1)
      >>> result.nonces, result.reused
      ((1, 1, 2, 3), ((0, 1),))
      >>> result.recovered
      b'user=alice&pin=4711&action=unlock-door-3'

   Only frames 0 and 1 share packet number 1. The known first frame is in that
   pair, so the attacker XORs the two ciphertexts with it and reads frame 1,
   the door PIN. Each reinstallation resets the counter once, so the number
   of reused pairs depends on how many frames went out before it. A real
   attacker can block message 4 again and trigger as many resets as needed.
