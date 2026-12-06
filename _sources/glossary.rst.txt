:orphan:

Glossary
========

Short definitions of the terms used across the subpackages. Hash functions,
elliptic curves, digital signatures, commitments and zero-knowledge proofs are
defined in `blockchainkit's glossary <https://cpoli.github.io/blockchainkit/glossary.html>`__.

.. glossary::
   :sorted:

   AES
      The Advanced Encryption Standard (Rijndael, 2001): a 128-bit block
      cipher of substitution-permutation rounds. See :mod:`cybersecuritykit.symmetric`.

   access control matrix
      Lampson's table of which subject may perform which operation on which
      object; access-control lists are its columns, capabilities its rows.
      See :mod:`cybersecuritykit.access`.

   annual loss expectancy
      Expected yearly loss from a threat: its cost per incident times its
      yearly rate. See :mod:`cybersecuritykit.risk`.

   avalanche effect
      The property that flipping one input bit flips about half the output
      bits of a cipher or hash.

   base-rate fallacy
      Ignoring how rare intrusions are: a detector with a 1% false-alarm rate
      raises mostly false alarms when attacks are one in a hundred thousand
      events (Axelsson 2000). See :mod:`cybersecuritykit.detection`.

   block cipher
      A keyed permutation of fixed-size blocks, such as DES or AES; a
      :term:`mode of operation` turns it into a cipher for long messages.

   buffer overflow
      Writing past the end of a buffer so that adjacent memory, such as a
      return address, is overwritten. Taught here on a toy virtual machine.
      See :mod:`cybersecuritykit.software`.

   CPA
      Correlation power analysis: rank key guesses by how well predicted
      power consumption correlates with measured traces (Brier, Clavier and
      Olivier 2004). See :mod:`cybersecuritykit.sidechannel`.

   ciphertext
      The scrambled output of encryption; the input is the :term:`plaintext`.

   CUSUM
      Cumulative-sum change detection: accumulate deviations from normal and
      alarm when the sum crosses a threshold. Used against SYN floods.

   dictionary attack
      Guessing passwords from a list of likely words and their variants,
      hashing each guess and comparing with stored hashes.

   differential cryptanalysis
      Biham and Shamir's attack that tracks how input differences propagate
      through a cipher's rounds.

   differential privacy
      A guarantee that a query's output distribution barely changes when one
      person's record is added or removed, controlled by a parameter
      :math:`\varepsilon`. See :mod:`cybersecuritykit.privacy`.

   ECB
      Electronic codebook, the mode that encrypts each block independently,
      so equal plaintext blocks give equal ciphertext blocks.

   epidemic model
      A compartment model (susceptible, infected, removed) of how a worm
      spreads through a population of hosts. See :mod:`cybersecuritykit.malware`.

   index of coincidence
      The probability that two letters drawn from a text are equal: about
      0.066 for English and 0.038 for uniformly random letters (Friedman 1922).
      See :mod:`cybersecuritykit.classical`.

   k-anonymity
      Sweeney's property that every record shares its quasi-identifiers with at
      least :math:`k - 1` others.

   key
      The secret parameter of a cipher; Kerckhoffs's principle says security
      must rest on it alone, not on the secrecy of the algorithm.

   lattice
      A regular grid of points in :math:`n`-dimensional space; finding short
      vectors in it is believed hard even for quantum computers. See
      :mod:`cybersecuritykit.pqc`.

   mode of operation
      A rule, such as ECB, CBC or CTR, for applying a :term:`block cipher` to
      messages longer than one block.

   padding oracle
      Any system that reveals whether a decrypted message had valid padding;
      Vaudenay (2002) showed this decrypts CBC ciphertexts byte by byte.

   plaintext
      The readable message before encryption.

   protocol
      An agreed sequence of messages between parties; a flawed one can be
      attacked without breaking any cipher. See :mod:`cybersecuritykit.protocols`.

   rank
      In a key-recovery attack, the position of the true key among all
      guesses ordered by score; rank 0 means the attack succeeded outright.

   salt
      A random value stored with each password hash so that equal passwords
      give different hashes and one guess cannot test every account at once.
      See :mod:`cybersecuritykit.auth`.

   side channel
      Information leaked by an implementation rather than its inputs and
      outputs: timing, power draw, electromagnetic emanation, keystroke gaps.

   SYN cookie
      A TCP sequence number that encodes connection state, so a server need
      not store half-open connections during a SYN flood. See
      :mod:`cybersecuritykit.network`.

   SYN flood
      A denial-of-service attack that exhausts a server's table of half-open
      TCP connections.

   threshold random walk
      Jung and colleagues' sequential test that flags a scanner after a run of
      failed connection attempts. See :mod:`cybersecuritykit.detection`.

   Vigenère cipher
      A polyalphabetic cipher that shifts each letter by the corresponding
      letter of a repeating keyword.

   worm
      A program that copies itself across a network. Here it is only ever a
      population model, never code. See :term:`epidemic model`.
