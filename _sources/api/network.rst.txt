cybersecuritykit.network
========================

.. include:: /_generated/nav/network.rst

.. automodule:: cybersecuritykit.network
   :no-members:

ARP and TCP spoofing, forged routes and prefix hijacks, packet filters and
their rule anomalies, SYN floods, reflection and amplification, port and
Internet-wide scanning, IP traceback, DNS cache poisoning and what DNS over
HTTPS hides, all on simulated hosts with documentation addresses. Nothing
opens a socket.

Every public name below is re-exported by the subpackage: import it as
``csk.network.<name>``. The plotting helpers are the exception: import them
explicitly from ``cybersecuritykit.network.visualizers``, which loads Matplotlib.

Types and results
-----------------

.. automodule:: cybersecuritykit.network.core.base
   :members:

Attacks, defences and traffic
-----------------------------

.. automodule:: cybersecuritykit.network.systems.arp
   :members:

.. automodule:: cybersecuritykit.network.systems.tcp
   :members:

.. automodule:: cybersecuritykit.network.systems.routing
   :members:

.. automodule:: cybersecuritykit.network.systems.firewall
   :members:

.. automodule:: cybersecuritykit.network.systems.synflood
   :members:

.. automodule:: cybersecuritykit.network.systems.scanning
   :members:

.. automodule:: cybersecuritykit.network.systems.smurf
   :members:

.. automodule:: cybersecuritykit.network.systems.marking
   :members:

.. automodule:: cybersecuritykit.network.systems.backscatter
   :members:

.. automodule:: cybersecuritykit.network.systems.anomalies
   :members:

.. automodule:: cybersecuritykit.network.systems.dns
   :members:

.. automodule:: cybersecuritykit.network.systems.bgp
   :members:

.. automodule:: cybersecuritykit.network.systems.zmap
   :members:

.. automodule:: cybersecuritykit.network.systems.amplification
   :members:

.. automodule:: cybersecuritykit.network.systems.ddos
   :members:

.. automodule:: cybersecuritykit.network.systems.doh
   :members:

.. automodule:: cybersecuritykit.network.systems.traffic
   :members:

Helpers
-------

.. automodule:: cybersecuritykit.network.utils.addresses
   :members:

.. automodule:: cybersecuritykit.network.utils.dns_wire
   :members:

Plotting
--------

.. automodule:: cybersecuritykit.network.visualizers.plots
   :members:
