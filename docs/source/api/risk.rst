cybersecuritykit.risk
=====================

.. include:: /_generated/nav/risk.rst

.. automodule:: cybersecuritykit.risk
   :no-members:

Fault and attack trees, attack graphs and Bayesian attack graphs, annualized
loss expectancy and FAIR, CVSS and EPSS scoring, vulnerability windows, the
economics of security investment and interdependence, Stackelberg security
games, cyber-insurance, heavy-tailed breach sizes, and the kill chain.

Every public name below is re-exported by the subpackage: import it as
``csk.risk.<name>``. The plotting helpers are the exception: import them
explicitly from ``cybersecuritykit.risk.visualizers``, which loads Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.risk.core.base
   :members:

Trees and attack graphs
-----------------------

.. automodule:: cybersecuritykit.risk.systems.fault_tree
   :members:

.. automodule:: cybersecuritykit.risk.systems.attack_tree
   :members:

.. automodule:: cybersecuritykit.risk.systems.attack_graph
   :members:

.. automodule:: cybersecuritykit.risk.systems.bayesian_attack_graph
   :members:

.. automodule:: cybersecuritykit.risk.systems.kill_chain
   :members:

Loss and vulnerabilities
------------------------

.. automodule:: cybersecuritykit.risk.systems.fips65
   :members:

.. automodule:: cybersecuritykit.risk.systems.fair
   :members:

.. automodule:: cybersecuritykit.risk.systems.vulnerability_window
   :members:

.. automodule:: cybersecuritykit.risk.systems.cvss
   :members:

.. automodule:: cybersecuritykit.risk.systems.epss
   :members:

Economics and games
-------------------

.. automodule:: cybersecuritykit.risk.systems.gordon_loeb
   :members:

.. automodule:: cybersecuritykit.risk.systems.interdependent
   :members:

.. automodule:: cybersecuritykit.risk.systems.free_riding
   :members:

.. automodule:: cybersecuritykit.risk.systems.insurance
   :members:

.. automodule:: cybersecuritykit.risk.systems.stackelberg
   :members:

.. automodule:: cybersecuritykit.risk.systems.herley
   :members:

.. automodule:: cybersecuritykit.risk.systems.breach_sizes
   :members:

Helpers
-------

.. automodule:: cybersecuritykit.risk.utils.sampling
   :members:

Plotting
--------

.. automodule:: cybersecuritykit.risk.visualizers.plots
   :members:
