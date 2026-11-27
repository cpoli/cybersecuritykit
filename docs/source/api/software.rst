cybersecuritykit.software
=========================

.. include:: /_generated/nav/software.rst

.. automodule:: cybersecuritykit.software
   :no-members:

Memory-safety bugs and the defences against them, on a toy 16-bit virtual
machine: Anderson's overflow, the Morris worm's fingerd attack and Aleph One's
stack smashing, return-into-libc and return-oriented programming, stack
canaries, ASLR, W^X and control-flow integrity, format-string and Heartbleed
leaks, then random, coverage-guided, symbolic and concolic bug finding, and
SQL injection and cross-site scripting against a toy query language and
template engine. Nothing touches the host: the machine's ``SHELL``
instruction only records its argument.

Every public name below is re-exported by the subpackage: import it as
``csk.software.<name>``. The plotting helpers are the exception: import them
explicitly from ``cybersecuritykit.software.visualizers``, which loads
Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.software.core.base
   :members:

The machine
-----------

.. automodule:: cybersecuritykit.software.systems.vm
   :members:

Attacks and defences
--------------------

.. automodule:: cybersecuritykit.software.systems.overflow
   :members:

.. automodule:: cybersecuritykit.software.systems.reuse
   :members:

.. automodule:: cybersecuritykit.software.systems.aslr
   :members:

.. automodule:: cybersecuritykit.software.systems.format_string
   :members:

.. automodule:: cybersecuritykit.software.systems.heartbleed
   :members:

Bug finding
-----------

.. automodule:: cybersecuritykit.software.systems.fuzzing
   :members:

.. automodule:: cybersecuritykit.software.systems.symbolic
   :members:

Web injection
-------------

.. automodule:: cybersecuritykit.software.systems.web
   :members:

Plots
-----

.. automodule:: cybersecuritykit.software.visualizers.plots
   :members:
