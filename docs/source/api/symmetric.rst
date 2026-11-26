cybersecuritykit.symmetric
==========================

.. include:: /_generated/nav/symmetric.rst

.. automodule:: cybersecuritykit.symmetric
   :no-members:

Block ciphers, modes of operation and their attacks: Shannon's substitution-
permutation network, LFSRs and Berlekamp-Massey, Feistel networks and the
Luby-Rackoff distinguisher, DES and AES in full, Hellman's time-memory
trade-off and the meet-in-the-middle attack, the FIPS 81 modes and the ECB
penguin, differential, linear, integral and slide cryptanalysis, CBC-MAC
forgery, RC4 and the FMS attack on WEP, the padding oracle, GCM nonce reuse
and Sweet32.

Every public name below is re-exported by the subpackage: import it as
``csk.symmetric.<name>``. The plotting helpers are the exception: import them
explicitly from ``cybersecuritykit.symmetric.visualizers``, which loads
Matplotlib.

:class:`~cybersecuritykit.symmetric.core.base.BlockCipher` is the stable
interface other subpackages build on: ``aes_cipher``, ``des_cipher``,
``spn_cipher`` and ``feistel_cipher`` return one, and every mode and generic
attack accepts one.

Types and results
-----------------

.. automodule:: cybersecuritykit.symmetric.core.base
   :members:

Ciphers
-------

.. automodule:: cybersecuritykit.symmetric.systems.spn
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.lfsr
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.feistel
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.des
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.aes
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.rc4
   :members:

Modes and authentication
------------------------

.. automodule:: cybersecuritykit.symmetric.systems.modes
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.mac
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.gcm
   :members:

Attacks
-------

.. automodule:: cybersecuritykit.symmetric.systems.hellman
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.mitm
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.luby_rackoff
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.differential
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.linear
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.square
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.slide
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.padding_oracle
   :members:

.. automodule:: cybersecuritykit.symmetric.systems.sweet32
   :members:

Helpers
-------

.. automodule:: cybersecuritykit.symmetric.utils.words
   :members:

Plotting
--------

.. automodule:: cybersecuritykit.symmetric.visualizers.plots
   :members:
