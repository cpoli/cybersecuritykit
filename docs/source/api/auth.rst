cybersecuritykit.auth
=====================

.. include:: /_generated/nav/auth.rst

.. automodule:: cybersecuritykit.auth
   :no-members:

Authentication on toy targets and synthetic corpora: one-way and salted
password files, bcrypt's adaptive cost and Argon2-style memory hardness,
dictionary, mangling-rule, PCFG and rainbow-table cracking, composition
policies, guessing metrics and Zipf fits, Lamport hash chains, HOTP and TOTP
with clock drift, CHAP, honeywords, iris-code biometrics, and WebAuthn origin
binding against relayed phishing. Password corpora come from seeded models;
no real password list is used.

Every public name under *Types and results* and *Schemes and attacks* is
re-exported by the subpackage: import it as ``csk.auth.<name>``. The toy RSA
helpers that sign WebAuthn assertions live in ``cybersecuritykit.auth.utils.rsa``,
and the plotting helpers must be imported explicitly from
``cybersecuritykit.auth.visualizers``, which loads Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.auth.core.base
   :members:

Schemes and attacks
-------------------

.. automodule:: cybersecuritykit.auth.systems.storage
   :members:

.. automodule:: cybersecuritykit.auth.systems.slowhash
   :members:

.. automodule:: cybersecuritykit.auth.systems.memoryhard
   :members:

.. automodule:: cybersecuritykit.auth.systems.dictionary
   :members:

.. automodule:: cybersecuritykit.auth.systems.rainbow
   :members:

.. automodule:: cybersecuritykit.auth.systems.pcfg
   :members:

.. automodule:: cybersecuritykit.auth.systems.corpus
   :members:

.. automodule:: cybersecuritykit.auth.systems.metrics
   :members:

.. automodule:: cybersecuritykit.auth.systems.zipf
   :members:

.. automodule:: cybersecuritykit.auth.systems.lamport
   :members:

.. automodule:: cybersecuritykit.auth.systems.otp
   :members:

.. automodule:: cybersecuritykit.auth.systems.chap
   :members:

.. automodule:: cybersecuritykit.auth.systems.honeywords
   :members:

.. automodule:: cybersecuritykit.auth.systems.biometrics
   :members:

.. automodule:: cybersecuritykit.auth.systems.webauthn
   :members:

Helpers
-------

.. automodule:: cybersecuritykit.auth.utils.rsa
   :members:

Plotting
--------

.. automodule:: cybersecuritykit.auth.visualizers.plots
   :members:
