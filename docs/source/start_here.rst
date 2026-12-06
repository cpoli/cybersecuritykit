:orphan:

Start here: security without the jargon
=======================================

You do not need a background in cryptography or networking to read this
course. Basic Python helps when running the experiments, but you can first
read the explanations and figures without running anything. Every attack here
runs against a toy target that the package itself defines; nothing touches a
real system.

One password, many questions
----------------------------

Imagine Alice choosing the password ``sunshine`` for a small web service. Each
step of that password's life raises a different question, and each question
belongs to a different subpackage:

* **Is it a good password?** People pick words in predictable ways, so an
  attacker guesses the popular ones first (:mod:`cybersecuritykit.auth`).
* **How does the server store it?** Not as the password itself, but as a
  *hash*: a fingerprint that is easy to compute and hard to reverse. A random
  *salt* makes two users with the same password store different fingerprints.
* **How does it travel?** A *protocol* is the agreed sequence of messages. A
  badly designed one lets an eavesdropper test guesses offline
  (:mod:`cybersecuritykit.protocols`).
* **What leaks besides the messages?** How long a computation takes, how much
  power it draws, even the gaps between keystrokes: these are *side channels*
  (:mod:`cybersecuritykit.sidechannel`).
* **Who may do what once Alice is logged in?** That is *access control*
  (:mod:`cybersecuritykit.access`).
* **Would anyone notice an attack?** That is *intrusion detection*
  (:mod:`cybersecuritykit.detection`), and whether it is worth paying for is
  *risk* (:mod:`cybersecuritykit.risk`).

The rest of the package follows the same pattern for ciphers, software bugs,
worms, networks and data privacy.

Try a fingerprint
-----------------

The server keeps a password file of fingerprints. Logging in recomputes the
fingerprint of what you typed and compares.

.. doctest::

   >>> passwords = csk.auth.password_file({"alice": "sunshine"}, salt_bits=32)
   >>> csk.auth.verify_password(passwords, "alice", "sunshine")
   True
   >>> csk.auth.verify_password(passwords, "alice", "Sunshine")
   False

A fingerprint cannot be run backwards, but it can be guessed forwards: hash
every word in a dictionary and look for a match.

.. doctest::

   >>> words = ["dragon", "monkey", "sunshine", "letmein"]
   >>> sorted(csk.auth.dictionary_attack(passwords, words).cracked)
   ['alice']

That is why a strong password matters even when the server does everything
right. The hash functions themselves are taught in the sibling package
`blockchainkit <https://cpoli.github.io/blockchainkit/>`__; here they are
borrowed from Python's ``hashlib``.

Try a cipher
------------

A cipher scrambles a message with a *key*. Julius Caesar shifted each letter
three places; al-Kindi noticed around 850 that the scrambled text still has
English's letter frequencies, so the shift can be read off them.

.. doctest::

   >>> secret = csk.classical.shift_encrypt("meet me by the old mill at noon", 3)
   >>> secret
   'PHHWPHEBWKHROGPLOODWQRRQ'
   >>> csk.classical.break_shift_cipher(secret).plaintext
   'MEETMEBYTHEOLDMILLATNOON'

Modern ciphers such as AES remove those statistics, and the attacks move
elsewhere: to how the cipher is used, and to what the hardware leaks. The
tutorial :doc:`/tutorials/frequency_to_side_channels` follows that path.

Where next
----------

* :doc:`/quickstart` installs the package and runs one attack from each of
  four domains.
* :doc:`/glossary` defines the terms used throughout.
* :doc:`/tutorials/index` cross several subpackages at once, and
  :doc:`/history/index` tells each field's story breakthrough by breakthrough.
