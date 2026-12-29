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
   :alt: Al-Kindi's letter frequencies of a shifted text against English, a differential-power-analysis peak at the correct AES key byte, and a worm contained by content filtering but not by address blacklisting, all drawn with cybersecuritykit
   :width: 100%

Every subpackage is grounded in the attacks and defences it implements, not
just coded against them: public functions carry runnable, CI-checked examples,
and each subpackage's :doc:`history </history/index>` page traces the
breakthroughs behind it -- from al-Kindi's frequency analysis to lattice-based
encryption -- each one linked to the code and the gallery experiment that
reproduce it:

- :mod:`cybersecuritykit.classical` -- classical ciphers and their cryptanalysis, from frequency analysis to Enigma and Lorenz

  .. image:: _static/images/readme_classical.png
     :alt: Letter frequencies of a Caesar ciphertext against English, the index of coincidence peaking at the Vigenère period, and a hill-climbing attack raising its bigram log-likelihood
     :width: 100%

- :mod:`cybersecuritykit.symmetric` -- block and stream ciphers, modes of operation, and differential and linear cryptanalysis

  .. image:: _static/images/readme_symmetric.png
     :alt: Bit flips spreading through four rounds of a substitution-permutation network, an image whose outline survives ECB encryption, and Sweet32 birthday collisions in a 24-bit block cipher
     :width: 100%

- :mod:`cybersecuritykit.pqc` -- post-quantum cryptography: codes, hashes, lattices, multivariate schemes and quantum attacks

  .. image:: _static/images/readme_pqc.png
     :alt: Shor's measured outcomes revealing the period of 7 mod 15, Grover's success probability over 256 items, and the Gram-Schmidt profile of a basis before and after LLL
     :width: 100%

- :mod:`cybersecuritykit.protocols` -- key exchange and authentication protocols, their formal analysis, and the attacks on them

  .. image:: _static/images/readme_protocols.png
     :alt: The Needham-Schroeder message sequence, Bleichenbacher's padding oracle narrowing the plaintext interval, and the Double Ratchet limiting a stolen state to two messages
     :width: 100%

- :mod:`cybersecuritykit.auth` -- password storage and cracking, one-time passwords, biometrics and WebAuthn

  .. image:: _static/images/readme_auth.png
     :alt: Offline dictionary guessing against recorded CHAP exchanges, Argon2's recomputation penalty for storing fewer blocks, and iris-code false accept and reject rates meeting at the equal error rate
     :width: 100%

- :mod:`cybersecuritykit.access` -- access-control models, from the access matrix and Bell-LaPadula to RBAC, ABAC and Zanzibar

  .. image:: _static/images/readme_access.png
     :alt: Lampson's access matrix after a delegated grant, the Bell-LaPadula lattice of security levels, and RBAC needing far fewer assignments than a full matrix
     :width: 100%

- :mod:`cybersecuritykit.software` -- memory-safety exploits, fuzzing, injection and their defences on a toy virtual machine

  .. image:: _static/images/readme_software.png
     :alt: Aleph One's NOP sled against an unknown stack shift, coverage-guided fuzzing finding edges random fuzzing misses, and brute-forcing ASLR on a fork server
     :width: 100%

- :mod:`cybersecuritykit.sidechannel` -- timing, power, fault, cache and acoustic side channels and their countermeasures

  .. image:: _static/images/readme_sidechannel.png
     :alt: Kocher's timing margin recovering each exponent bit, a differential-power-analysis peak at the correct key byte, and CPA reaching rank zero in fewer traces than DPA
     :width: 100%

- :mod:`cybersecuritykit.malware` -- worms, viruses and botnets as epidemic models, with scanning and containment

  .. image:: _static/images/readme_malware.png
     :alt: The Morris worm's logistic spread, its load exploding as the reinfection probability grows, and containment by content filtering against address blacklisting
     :width: 100%

- :mod:`cybersecuritykit.network` -- spoofing, flooding, scanning, DNS and BGP attacks on simulated host stacks

  .. image:: _static/images/readme_network.png
     :alt: A SYN flood swamping benign traffic, bandwidth amplification factors of UDP protocols, and a more-specific BGP prefix hijacking every autonomous system
     :width: 100%

- :mod:`cybersecuritykit.detection` -- intrusion detection: signature matching, anomaly detection, evaluation and evasion

  .. image:: _static/images/readme_detection.png
     :alt: ROC curves for four detector separations, the base-rate fallacy for a perfect detector, and a CUSUM statistic raising an alarm during a SYN flood
     :width: 100%

- :mod:`cybersecuritykit.privacy` -- anonymization, reconstruction attacks, differential privacy and membership inference

  .. image:: _static/images/readme_privacy.png
     :alt: Randomized-response estimates of a sensitive fraction, Laplace-mechanism releases of a count, and a membership-inference threshold separating members from outsiders
     :width: 100%

- :mod:`cybersecuritykit.risk` -- risk analysis, attack trees, vulnerability scoring and the economics of security

  .. image:: _static/images/readme_risk.png
     :alt: Gordon and Loeb's optimal security investment, a FAIR loss exceedance curve with its percentiles, and where the kill chain stops intrusions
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
- `earthsciencekit <https://cpoli.github.io/earthsciencekit/>`__ -- Earth-system science
- `engineeringkit <https://cpoli.github.io/engineeringkit/>`__ -- computational engineering
- `financialkit <https://cpoli.github.io/financialkit/>`__ -- quantitative finance
- `generativeaikit <https://cpoli.github.io/generativeaikit/>`__ -- language models and generative AI
- `mathematicskit <https://cpoli.github.io/mathematicskit/>`__ -- computational mathematics
- `physicskit <https://cpoli.github.io/physicskit/>`__ -- computational physics
- `tbkit <https://cpoli.github.io/tbkit/>`__ -- tight-binding models, band topology and quantum transport
