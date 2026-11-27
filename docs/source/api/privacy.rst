cybersecuritykit.privacy
========================

.. include:: /_generated/nav/privacy.rst

.. automodule:: cybersecuritykit.privacy
   :no-members:

Data privacy on synthetic people: Warner's randomized response, query
restriction and the tracker that defeats it, Dinur-Nissim reconstruction and
the census attack, linkage and sparse-data re-identification, Homer's
genomic-mixture test and membership inference, k-anonymity, l-diversity and
t-closeness, and differential privacy from the Laplace and exponential
mechanisms through advanced composition and Rényi accounting to RAPPOR and
DP-SGD. Every person, rating and genotype is generated from a seed; none is
real.

Every public name below is re-exported by the subpackage: import it as
``csk.privacy.<name>``. The plotting helpers are the exception: import them
explicitly from ``cybersecuritykit.privacy.visualizers``, which loads
Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.privacy.core.base
   :members:

Data, attacks and mechanisms
----------------------------

.. automodule:: cybersecuritykit.privacy.systems.population
   :members:

.. automodule:: cybersecuritykit.privacy.systems.randomized_response
   :members:

.. automodule:: cybersecuritykit.privacy.systems.tracker
   :members:

.. automodule:: cybersecuritykit.privacy.systems.reconstruction
   :members:

.. automodule:: cybersecuritykit.privacy.systems.census
   :members:

.. automodule:: cybersecuritykit.privacy.systems.linkage
   :members:

.. automodule:: cybersecuritykit.privacy.systems.anonymity
   :members:

.. automodule:: cybersecuritykit.privacy.systems.sparse
   :members:

.. automodule:: cybersecuritykit.privacy.systems.genomic
   :members:

.. automodule:: cybersecuritykit.privacy.systems.membership
   :members:

.. automodule:: cybersecuritykit.privacy.systems.mechanisms
   :members:

.. automodule:: cybersecuritykit.privacy.systems.composition
   :members:

.. automodule:: cybersecuritykit.privacy.systems.renyi
   :members:

.. automodule:: cybersecuritykit.privacy.systems.rappor
   :members:

.. automodule:: cybersecuritykit.privacy.systems.dpsgd
   :members:

Helpers
-------

.. automodule:: cybersecuritykit.privacy.utils.linear
   :members:

Plotting
--------

.. automodule:: cybersecuritykit.privacy.visualizers.plots
   :members:
