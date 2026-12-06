One password's life
===================

A password is attacked at every stage: where it is stored, while it crosses the
network, and even as it is typed. This tutorial follows one password, Alice's
``sunshine``, through :mod:`cybersecuritykit.auth`,
:mod:`cybersecuritykit.protocols` and :mod:`cybersecuritykit.sidechannel`.
Each attack runs against a toy target that the package defines.

The users and the attacker's word list are shared by every step:

.. doctest::

   >>> users = {"alice": "Sunshine", "bob": "dragon", "carol": "correct horse battery"}
   >>> words = ["dragon", "monkey", "sunshine", "letmein", "password", "shadow", "master"]

1. At rest: the password file
-----------------------------

Morris and Thompson (1979) observed that Unix users chose short, predictable
passwords, and that storing only their hashes did not stop an attacker who
could hash a dictionary. Their fix was a *salt* and a deliberately slow hash.
``dictionary_attack`` tries every word under a small set of mangling rules
(capitalize, append a digit, and so on):

.. doctest::

   >>> fast = csk.auth.password_file(users)
   >>> attack = csk.auth.dictionary_attack(fast, words)
   >>> sorted(attack.cracked), attack.guesses, attack.hashes
   (['alice', 'bob'], 112, 112)

With no salt, one hash of each guess is compared with every account at once.
A 32-bit salt and 1000 rounds change the cost, but not the outcome:

.. doctest::

   >>> slow = csk.auth.password_file(users, salt_bits=32, rounds=1000)
   >>> attack = csk.auth.dictionary_attack(slow, words)
   >>> sorted(attack.cracked), attack.guesses, attack.hashes
   (['alice', 'bob'], 112, 123000)

The attacker made the same 112 guesses but computed over a thousand times as
many hashes: salts force a separate attack on every account, and rounds make
every hash slower. Neither saves a dictionary word, which is why Carol's
passphrase is the only one left. The purpose-built key-derivation functions,
PBKDF2 and scrypt, are taught in `blockchainkit
<https://cpoli.github.io/blockchainkit/>`__; :mod:`cybersecuritykit.auth` covers
bcrypt, Argon2 and the guessing statistics.

How guessable are passwords in general? Bonneau (2012) argued for measuring
the attacker's work rather than Shannon entropy. On a synthetic corpus of 2000
passwords drawn from a Zipf-like distribution:

.. doctest::

   >>> m = csk.auth.guessing_metrics(csk.auth.synthetic_corpus(2000, seed=1))
   >>> round(m.shannon, 1), round(m.min_entropy, 1), round(m.guesswork, 1)
   (9.2, 4.0, 8.2)

Shannon entropy suggests 9.2 bits, but the most popular password alone is
guessed with odds of one in :math:`2^{4}`.

2. In transit: challenge and response
-------------------------------------

CHAP (1996) never sends the password: the server sends a random challenge
and the client returns a hash of the challenge and the password. An
eavesdropper who records one exchange can still test guesses offline:

.. doctest::

   >>> exchange = csk.auth.chap_exchange("alice", "sunshine", seed=3)
   >>> dict(csk.auth.chap_dictionary_attack([exchange], words).cracked)
   {'alice': 'sunshine'}

Bellovin and Merritt's encrypted key exchange (EKE, 1992) fixes that: the
password encrypts an ephemeral Diffie-Hellman value, so every wrong guess
decrypts to a plausible random number and the transcript confirms nothing.

.. doctest::

   >>> chap = csk.protocols.dictionary_attack(words, "sunshine", protocol="challenge-response")
   >>> chap.recovered, chap.candidates
   ('sunshine', ('sunshine',))
   >>> eke = csk.protocols.dictionary_attack(words, "sunshine", protocol="eke")
   >>> eke.recovered, len(eke.candidates)
   (None, 7)

Against challenge-response one candidate survives; against EKE all seven do.

3. As it is typed: keystroke timing
-----------------------------------

Song, Wagner and Tian (2001) showed that SSH's interactive mode sent each
keystroke in its own packet, so an eavesdropper sees the gaps between key
presses. Those gaps depend on which keys are pressed, which hands press them,
and how far apart the keys are:

.. doctest::

   >>> gaps = csk.sidechannel.keystroke_latencies("sunshine", seed=4)
   >>> result = csk.sidechannel.keystroke_attack(gaps, words)
   >>> result.candidates[:2]
   ('sunshine', 'password')

The timings alone put ``sunshine`` first among the attacker's words, without
breaking any cryptography. The protocol and the cipher were both sound; the
leak came from the implementation.

What this shows
---------------

* A slow, salted hash raises the cost of each guess but cannot rescue a
  guessable password (:doc:`/history/auth_breakthroughs`).
* A protocol can protect a weak password from offline guessing, if it is
  designed so that the transcript cannot confirm a guess
  (:doc:`/history/protocols_breakthroughs`).
* Side channels go around both (:doc:`/history/sidechannel_breakthroughs`).
  One-time passwords and Lamport's hash chains, which make a recorded password
  useless, are in :mod:`cybersecuritykit.auth`; the hash-based signatures that
  share Lamport's idea are taught in blockchainkit.
