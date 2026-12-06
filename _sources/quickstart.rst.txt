:orphan:

Quickstart: four attacks in four domains
========================================

We will break a cipher, crack a password file, recover a key byte from power
traces, and stop a worm. You need basic Python, but no security background.
Read :doc:`/start_here` first if hashes, ciphers or keys are unfamiliar.

Install
-------

With Python 3.10 or newer, in a virtual environment:

.. code-block:: bash

   python -m venv .venv
   source .venv/bin/activate          # on Windows: .venv\Scripts\activate
   python -m pip install cybersecuritykit jupyterlab

JupyterLab runs the notebooks. To work on the package itself, clone the
repository and install it in editable mode with ``pip install -e ".[dev]"``
instead. The same steps are in the `quickstart notebook
<https://colab.research.google.com/github/cpoli/cybersecuritykit/blob/main/notebooks/quickstart.ipynb>`__,
which runs in Colab with nothing installed.

Every example below starts from:

.. code-block:: python

   import cybersecuritykit as csk

Every random choice takes an explicit ``seed``, so you get the numbers shown.

1. Break a cipher with statistics
---------------------------------

Vigenère's cipher shifts each letter by a different amount, cycling through a
keyword. Friedman's index of coincidence finds the keyword length: the
probability that two letters agree is about 0.066 in English and 0.038 for
random letters, and only the right period brings English's value back.

.. doctest::

   >>> text = ("the messenger rode north through the night carrying word that the "
   ...         "fort had fallen and that the garrison would need fresh horses "
   ...         "before the snow closed the pass and no rider could reach the "
   ...         "valley until spring")
   >>> ciphertext = csk.classical.vigenere_encrypt(text, "CIPHER")
   >>> csk.classical.coincidence_profile(ciphertext).best_period
   6
   >>> csk.classical.break_vigenere(ciphertext, 6).key
   'CIPHER'

See :doc:`/history/classical_breakthroughs` for Kasiski, Friedman and the
machines that came after.

2. Crack a password file
------------------------

A server stores fingerprints of passwords, not passwords. A *salt* stops one
guess from testing every user at once, and *rounds* of hashing make each guess
slower; neither saves a dictionary word.

.. doctest::

   >>> users = {"alice": "Sunshine", "bob": "dragon", "carol": "correct horse battery"}
   >>> words = ["dragon", "monkey", "sunshine", "letmein", "password"]
   >>> fast = csk.auth.password_file(users)
   >>> slow = csk.auth.password_file(users, salt_bits=32, rounds=1000)
   >>> sorted(csk.auth.dictionary_attack(fast, words).cracked)
   ['alice', 'bob']
   >>> sorted(csk.auth.dictionary_attack(slow, words).cracked)
   ['alice', 'bob']
   >>> csk.auth.dictionary_attack(fast, words).hashes
   80
   >>> csk.auth.dictionary_attack(slow, words).hashes
   89000

``Sunshine`` fell to the *capitalize* rule. Only Carol's long passphrase
survives. The key-derivation functions built for this job, PBKDF2 and scrypt,
are taught in `blockchainkit <https://cpoli.github.io/blockchainkit/>`__; here
:mod:`cybersecuritykit.auth` covers bcrypt and Argon2.

3. Read a key from a power trace
--------------------------------

A chip running AES draws slightly more power when it handles a byte with more
one-bits. Correlation power analysis guesses one key byte, predicts that
power for each of 200 simulated traces, and keeps the guess that correlates
best.

.. doctest::

   >>> key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
   >>> traces = csk.sidechannel.aes_power_traces(key, 200, seed=1)
   >>> result = csk.sidechannel.cpa_attack(traces, 0)
   >>> hex(result.key_byte), result.rank(key[0])
   ('0x2b', 0)

Rank 0 means the true key byte came first. Repeat for the other fifteen bytes
and the key is gone, although the cipher itself is unbroken.

4. Stop a worm
--------------

Worms are modelled here as epidemics, never as code that spreads. Moore and
colleagues compared two ways to contain one: blacklisting infected addresses,
or filtering the worm's content.

.. doctest::

   >>> address = csk.malware.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="address")
   >>> content = csk.malware.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="content")
   >>> content.infected[-1] < address.infected[-1]
   True

Filtering content stops the worm sooner because it blocks every infected host
at once, without waiting to identify each one.

Next steps
----------

* Draw any of these with the subpackage's ``visualizers``, for example
  ``csk.sidechannel.visualizers.plot_key_rank``.
* Browse the :doc:`gallery </examples/index>`: every example runs in the
  browser through JupyterLite.
* Follow a :doc:`tutorial </tutorials/index>` across several subpackages, then
  try the :doc:`/exercises/index`.
