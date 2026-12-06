cybersecuritykit: Learn How Cybersecurity Works in Python
=========================================================

.. include:: /_generated/vars.rst

**cybersecuritykit** is a teaching toolkit for cybersecurity, spanning
|num_subpackages| subpackages -- from classical ciphers and block-cipher
cryptanalysis to security protocols, access control, side channels, software
exploitation, intrusion detection, malware epidemics, data privacy and risk --
under one small, typed API. It's built for students working through a course,
curious learners who want to see how an attack actually works, and educators
building a demonstration. Every construction is written out in plain Python on
the standard library, with parameters small enough that each value can be
inspected.

.. image:: _static/images/readme_hero.png
   :alt: A Caesar shift keeping English's letter frequencies, an AES key byte recovered from power traces, and worm containment as an epidemic, all drawn with cybersecuritykit
   :width: 100%

Every subpackage is grounded in the attacks and defences it implements, not
just coded against them: public functions carry runnable, CI-checked examples,
and each subpackage's :doc:`history </history/index>` page traces the
breakthroughs behind it -- from al-Kindi's frequency analysis to lattice-based
encryption -- each one linked to the code and the gallery experiment that
reproduce it:

- :mod:`cybersecuritykit.classical` -- classical ciphers and their cryptanalysis, from frequency analysis to Enigma and Lorenz

  .. image:: _static/images/readme_classical.png
     :alt: Letter frequencies, the index of coincidence, and a hill-climbing break
     :width: 100%

- :mod:`cybersecuritykit.symmetric` -- block and stream ciphers, modes of operation, and differential and linear cryptanalysis

  .. image:: _static/images/readme_symmetric.png
     :alt: The avalanche effect, an ECB pattern, and Sweet32 birthday collisions
     :width: 100%

- :mod:`cybersecuritykit.pqc` -- post-quantum cryptography: codes, hashes, lattices, multivariate schemes and quantum attacks

  .. image:: _static/images/readme_pqc.png
     :alt: Shor's period distribution, Grover's success probability, and an LLL-reduced basis
     :width: 100%

- :mod:`cybersecuritykit.protocols` -- key exchange and authentication protocols, their formal analysis, and the attacks on them

  .. image:: _static/images/readme_protocols.png
     :alt: A Needham-Schroeder sequence diagram, Bleichenbacher's interval narrowing, and ratchet compromise
     :width: 100%

- :mod:`cybersecuritykit.auth` -- password storage and cracking, one-time passwords, biometrics and WebAuthn

  .. image:: _static/images/readme_auth.png
     :alt: Dictionary cracking curves, Argon2's memory trade-off, and biometric FAR/FRR
     :width: 100%

- :mod:`cybersecuritykit.access` -- access-control models, from the access matrix and Bell-LaPadula to RBAC, ABAC and Zanzibar

  .. image:: _static/images/readme_access.png
     :alt: An access matrix, the Bell-LaPadula lattice, and RBAC scaling
     :width: 100%

- :mod:`cybersecuritykit.software` -- memory-safety exploits, fuzzing, injection and their defences on a toy virtual machine

  .. image:: _static/images/readme_software.png
     :alt: A toy-VM memory map, stack-smash success, and ASLR brute-force attempts
     :width: 100%

- :mod:`cybersecuritykit.sidechannel` -- timing, power, fault, cache and acoustic side channels and their countermeasures

  .. image:: _static/images/readme_sidechannel.png
     :alt: Timing margins per key bit, CPA and DPA key rank, and a TVLA test
     :width: 100%

- :mod:`cybersecuritykit.malware` -- worms, viruses and botnets as epidemic models, with scanning and containment

  .. image:: _static/images/readme_malware.png
     :alt: Containment strategies, the Morris worm's load, and scan redundancy
     :width: 100%

- :mod:`cybersecuritykit.network` -- spoofing, flooding, scanning, DNS and BGP attacks on simulated host stacks

  .. image:: _static/images/readme_network.png
     :alt: A SYN flood, amplification factors, and a BGP prefix hijack
     :width: 100%

- :mod:`cybersecuritykit.detection` -- intrusion detection: signature matching, anomaly detection, evaluation and evasion

  .. image:: _static/images/readme_detection.png
     :alt: An ROC curve, the base-rate fallacy, and a CUSUM alarm
     :width: 100%

- :mod:`cybersecuritykit.privacy` -- anonymization, reconstruction attacks, differential privacy and membership inference

  .. image:: _static/images/readme_privacy.png
     :alt: Randomized response, Laplace releases, and membership-inference scores
     :width: 100%

- :mod:`cybersecuritykit.risk` -- risk analysis, attack trees, vulnerability scoring and the economics of security

  .. image:: _static/images/readme_risk.png
     :alt: The Gordon-Loeb investment curve, a FAIR loss exceedance curve, and the kill chain
     :width: 100%

.. important::

   This is teaching software, and **everything is simulated**: toy ciphers and
   keys, a toy machine for memory-safety bugs, synthetic packets and logs, and
   epidemic models instead of malware. Nothing in the package opens a socket,
   scans a host, or runs an exploit against a real system. For real systems,
   use audited libraries and tools.

Hashes, elliptic curves, signatures (including Lamport's), commitments, zero
knowledge and PBKDF2/scrypt live in the sibling package `blockchainkit
<https://cpoli.github.io/blockchainkit/>`__; cybersecuritykit links to it
rather than teaching them twice.

**cybersecuritykit** is part of a family of packages that share the same
architecture, API conventions, and history-driven documentation.

Install and try it
------------------

.. code-block:: bash

   pip install cybersecuritykit

``import cybersecuritykit`` loads only the standard library; Matplotlib and
NumPy are installed for each subpackage's plotting helpers in ``visualizers``.

To try it without installing anything, open the
`quickstart notebook <https://colab.research.google.com/github/cpoli/cybersecuritykit/blob/main/notebooks/quickstart.ipynb>`__
in Colab, or use the **JupyterLite** button at the top of every gallery
example. Every gallery also has a download-all button for its scripts and
notebooks. New to the topic? Begin with :doc:`/start_here` and
:doc:`/quickstart`, keep the :doc:`/glossary` nearby, and follow the
:doc:`tutorials </tutorials/index>` with their :doc:`exercises
</exercises/index>`. :doc:`/contributing` covers development.

Conventionally imported as ``csk``:

.. code-block:: python

   import cybersecuritykit as csk

   ciphertext = csk.classical.shift_encrypt("attack the eastern gate at dawn", 3)
   print(csk.classical.break_shift_cipher(ciphertext).shift)  # 3

.. toctree::
   :maxdepth: 2
   :caption: Subpackages
   :hidden:

   subpackages/index

.. toctree::
   :maxdepth: 2
   :caption: History
   :hidden:

   history/index

.. toctree::
   :maxdepth: 2
   :caption: Examples
   :hidden:

   examples/index

.. toctree::
   :maxdepth: 2
   :caption: Learn
   :hidden:

   tutorials/index
   exercises/index

.. toctree::
   :maxdepth: 2
   :caption: API
   :hidden:

   api/index

.. rubric:: Related toolkits

Sibling Python toolkits for learning and teaching, built the same way:

- `blockchainkit <https://cpoli.github.io/blockchainkit/>`__ -- cryptography and blockchains
- `chemistrykit <https://cpoli.github.io/chemistrykit/>`__ -- computational chemistry
- `engineeringkit <https://cpoli.github.io/engineeringkit/>`__ -- computational engineering
- `financialkit <https://cpoli.github.io/financialkit/>`__ -- quantitative finance
- `mathematicskit <https://cpoli.github.io/mathematicskit/>`__ -- computational mathematics
- `physicskit <https://cpoli.github.io/physicskit/>`__ -- computational physics
- `tbkit <https://cpoli.github.io/tbkit/>`__ -- tight-binding models, band topology and quantum transport
