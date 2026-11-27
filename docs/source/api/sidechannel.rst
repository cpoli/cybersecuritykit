cybersecuritykit.sidechannel
============================

.. include:: /_generated/nav/sidechannel.rst

.. automodule:: cybersecuritykit.sidechannel
   :no-members:

Side-channel and fault attacks on simulated devices: timing, cache, power,
electromagnetic, acoustic and keystroke channels, fault injection, and the
countermeasures and tests that answer them (masking, the probing model,
TVLA). Every device is a seeded model over the toy AES of
:mod:`cybersecuritykit.symmetric` or the toy RSA of
:mod:`cybersecuritykit.protocols`; nothing reads a timer, a sensor or real
hardware.

Every public name below is re-exported by the subpackage: import it as
``csk.sidechannel.<name>``. The plotting helpers are the exception: import
them explicitly from ``cybersecuritykit.sidechannel.visualizers``, which loads
Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.sidechannel.core.base
   :members:

Timing and cache attacks
------------------------

.. automodule:: cybersecuritykit.sidechannel.systems.timing
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.remote
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.cache
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.lucky13
   :members:

Power analysis
--------------

.. automodule:: cybersecuritykit.sidechannel.systems.power
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.templates
   :members:

Countermeasures and leakage assessment
--------------------------------------

.. automodule:: cybersecuritykit.sidechannel.systems.masking
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.probing
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.tvla
   :members:

Fault attacks
-------------

.. automodule:: cybersecuritykit.sidechannel.systems.faults
   :members:

Emanations
----------

.. automodule:: cybersecuritykit.sidechannel.systems.emanation
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.keystroke
   :members:

.. automodule:: cybersecuritykit.sidechannel.systems.acoustic
   :members:

Plots
-----

.. automodule:: cybersecuritykit.sidechannel.visualizers.plots
   :members:
