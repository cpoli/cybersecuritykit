cybersecuritykit.detection
==========================

.. include:: /_generated/nav/detection.rst

.. automodule:: cybersecuritykit.detection
   :no-members:

Signature matching with Aho-Corasick and Boyer-Moore, Snort-like rules and
Polygraph signatures; anomaly detection with Denning's profiles, Forrest's
system-call n-grams and isolation forests; the statistics of alarms (ROC
curves, the base-rate fallacy, CUSUM and the threshold random walk); Bro's
events, honeypots, reassembly evasion and alert correlation; and the
evaluation pitfalls of McHugh and of Sommer and Paxson. Audit trails, system
calls and packet traces are all synthetic; packet traces come from
:mod:`cybersecuritykit.network.systems.traffic`.

Every public name below is re-exported by the subpackage: import it as
``csk.detection.<name>``. The plotting helpers are the exception: import them
explicitly from ``cybersecuritykit.detection.visualizers``, which loads Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.detection.core.base
   :members:

Detectors and models
--------------------

.. automodule:: cybersecuritykit.detection.systems.matching
   :members:

.. automodule:: cybersecuritykit.detection.systems.snort
   :members:

.. automodule:: cybersecuritykit.detection.systems.polygraph
   :members:

.. automodule:: cybersecuritykit.detection.systems.audit
   :members:

.. automodule:: cybersecuritykit.detection.systems.syscalls
   :members:

.. automodule:: cybersecuritykit.detection.systems.iforest
   :members:

.. automodule:: cybersecuritykit.detection.systems.roc
   :members:

.. automodule:: cybersecuritykit.detection.systems.baserate
   :members:

.. automodule:: cybersecuritykit.detection.systems.cusum
   :members:

.. automodule:: cybersecuritykit.detection.systems.trw
   :members:

.. automodule:: cybersecuritykit.detection.systems.flows
   :members:

.. automodule:: cybersecuritykit.detection.systems.bro
   :members:

.. automodule:: cybersecuritykit.detection.systems.honeypot
   :members:

.. automodule:: cybersecuritykit.detection.systems.reassembly
   :members:

.. automodule:: cybersecuritykit.detection.systems.correlation
   :members:

.. automodule:: cybersecuritykit.detection.systems.evaluation
   :members:

Helpers
-------

.. automodule:: cybersecuritykit.detection.utils.inputs
   :members:

Plotting
--------

.. automodule:: cybersecuritykit.detection.visualizers.plots
   :members:
