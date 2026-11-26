# Changelog

## [Unreleased]

### Added

- Package scaffold: thirteen subpackages (`classical`, `symmetric`, `pqc`,
  `protocols`, `auth`, `access`, `software`, `sidechannel`, `malware`,
  `network`, `detection`, `privacy`, `risk`), shared argument validation and
  constants, documentation skeleton with the simulation-only scope page, and
  CI, docs and release workflows.
- `classical`: shift, Alberti, Vigenère, Playfair, ADFGVX, Vernam, Hill,
  Enigma I and Lorenz ciphers with their historical attacks (frequency
  analysis, Kasiski, index of coincidence, Playfair annealing, a Painvin-style
  ADFGVX break, two-time pad crib dragging, Hill known-plaintext, Rejewski's
  characteristics, a crib-driven bombe, Tutte's period test), Shannon's
  perfect secrecy, unicity distance and spurious-key counts, and
  hill-climbing and annealing solvers for simple and homophonic substitution;
  attack results report how many candidates they scored;
  a 16-entry history page, 16 gallery examples and ten exercises.
- `pqc`: Prange's information-set decoding, McEliece and Niederreiter,
  Winternitz, XMSS and SPHINCS-style signatures, LLL reduction, Ajtai's SIS
  hash, NTRU, Regev's LWE, Ring-LWE and a Kyber-like KEM, Lyubashevsky's
  Fiat-Shamir with aborts, Matsumoto-Imai with Patarin's linearization, oil
  and vinegar and Beullens's attack on Rainbow, and state-vector simulations
  of Shor's period finding and Grover's search; an 18-entry history page,
  18 gallery examples and 18 exercises.
- `auth`: unsalted and salted password files with crypt(3)-style hashing,
  bcrypt-style adaptive cost, an Argon2-style memory-hard hash with a
  trade-off attack, Klein's mangling rules, rainbow tables, Weir's PCFG
  guessing, seeded synthetic corpora under composition policies, Bonneau's
  guessing metrics and Zipf fits, Lamport hash chains, CHAP, HOTP and TOTP
  (RFC 4226 and RFC 6238 vectors) with clock drift, honeywords, Daugman-style
  iris codes with FAR/FRR, and WebAuthn origin binding against a simulated
  phishing relay; a 17-entry history page, 17 gallery examples and 17
  exercises.
