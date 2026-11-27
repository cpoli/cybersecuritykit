cybersecuritykit.protocols
==========================

.. include:: /_generated/nav/protocols.rst

.. automodule:: cybersecuritykit.protocols
   :no-members:

Key exchange, authentication and secure-channel protocols, the formal methods
that analyse them, and the attacks that broke them: from Diffie-Hellman and
Needham-Schroeder to Bleichenbacher's oracle, Logjam, KRACK, Signal and
TLS 1.3. Every run is a simulated transcript between named parties on toy key
sizes; nothing touches a network.

Every public name below is re-exported by the subpackage: import it as
``csk.protocols.<name>``. The plotting helpers are the exception: import them
explicitly from ``cybersecuritykit.protocols.visualizers``, which loads Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.protocols.core.base
   :members:

Public-key building blocks
--------------------------

.. automodule:: cybersecuritykit.protocols.systems.rsa
   :members:

.. automodule:: cybersecuritykit.protocols.systems.diffie_hellman
   :members:

Authentication and key distribution
-----------------------------------

.. automodule:: cybersecuritykit.protocols.systems.needham_schroeder
   :members:

.. automodule:: cybersecuritykit.protocols.systems.kerberos
   :members:

.. automodule:: cybersecuritykit.protocols.systems.bellare_rogaway
   :members:

.. automodule:: cybersecuritykit.protocols.systems.eke
   :members:

.. automodule:: cybersecuritykit.protocols.systems.sigma
   :members:

Formal analysis
---------------

.. automodule:: cybersecuritykit.protocols.systems.dolev_yao
   :members:

.. automodule:: cybersecuritykit.protocols.systems.ban
   :members:

.. automodule:: cybersecuritykit.protocols.systems.model_checking
   :members:

Secure channels
---------------

.. automodule:: cybersecuritykit.protocols.systems.negotiation
   :members:

.. automodule:: cybersecuritykit.protocols.systems.renegotiation
   :members:

.. automodule:: cybersecuritykit.protocols.systems.tls13
   :members:

.. automodule:: cybersecuritykit.protocols.systems.signal
   :members:

.. automodule:: cybersecuritykit.protocols.systems.krack
   :members:

Helpers
-------

.. automodule:: cybersecuritykit.protocols.utils.primes
   :members:

.. automodule:: cybersecuritykit.protocols.utils.symmetric
   :members:

.. automodule:: cybersecuritykit.protocols.utils.trace
   :members:

Plotting
--------

.. automodule:: cybersecuritykit.protocols.visualizers.plots
   :members:
