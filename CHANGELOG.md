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
- `malware`: von Neumann's self-reproducing automaton, Cohen's undecidability
  argument on a toy language, the Morris worm's reinfection load, SIS
  epidemics and the Kephart-White and Pastor-Satorras-Vespignani thresholds on
  random and scale-free graphs, address-book and profile worms, random,
  hit-list and permutation scanning with the logistic fit, Zou's two-factor
  model, bandwidth-limited spread, Williamson's throttle, Moore's containment
  requirements, a kill switch, peer-to-peer takedowns, domain generation under
  `.test` and default-credential botnets, all as models with no executable
  payload; a 17-entry history page, 17 gallery examples and 17 exercises.
- `risk`: fault trees with MOCUS cut sets, attack trees, attack graphs with
  minimal critical sets, Bayesian attack graphs, FIPS 65 annualized loss
  expectancy, FAIR Monte Carlo, windows of vulnerability, CVSS v3.1 base
  scores, an EPSS-style logistic exploit predictor, the Gordon-Loeb model,
  Kunreuther-Heal interdependent security, Varian's weakest link, total
  effort and best shot, beta-binomial cyber-insurance, Stackelberg security
  games, Herley's value of security advice, heavy-tailed breach-size fits and
  the kill chain; a 17-entry history page, 17 gallery examples and 17
  exercises.
- `access`: Dennis-Van Horn capabilities, Lampson's access matrix with copy
  flags, Anderson's reference monitor, Bell-LaPadula and Biba levels on a
  security lattice (with the low-water mark), a Saltzer-Schroeder
  least-privilege audit, bounded Harrison-Ruzzo-Ullman safety search with
  the Turing machine reduction, the take-grant island theorem and rule
  derivations, Goguen-Meseguer noninterference, Orange Book ratings,
  Clark-Wilson triples and IVP, Hardy's confused deputy, the Brewer-Nash
  Chinese wall, RBAC with hierarchies, PolicyMaker compliance checking,
  XACML-style ABAC combining algorithms and Zanzibar relation tuples; a
  17-entry history page, 17 gallery examples and 17 exercises.
- `auth`: unsalted and salted password files with crypt(3)-style hashing,
  bcrypt-style adaptive cost, an Argon2-style memory-hard hash with a
  trade-off attack, Klein's mangling rules, rainbow tables, Weir's PCFG
  guessing, seeded synthetic corpora under composition policies, Bonneau's
  guessing metrics and Zipf fits, Lamport hash chains, CHAP, HOTP and TOTP
  (RFC 4226 and RFC 6238 vectors) with clock drift, honeywords, Daugman-style
  iris codes with FAR/FRR, and WebAuthn origin binding against a simulated
  phishing relay; a 17-entry history page, 17 gallery examples and 17
  exercises.
- `network`: RFC 826 ARP cache poisoning, Morris's 4.2BSD sequence-number
  prediction against RFC 1948 ISNs, Bellovin's forged RIP host routes,
  stateless and stateful first-match packet filters, SYN floods and SYN
  cookies, Nmap's six scan types on simulated host stacks, Smurf
  amplification, probabilistic packet marking, backscatter telescopes,
  Al-Shaer-Hamed rule anomalies, classic and Kaminsky DNS cache poisoning
  over a DNS wire encoder, BGP prefix hijacks with origin validation on
  documentation-ASN graphs, ZMap's cyclic scan order and scan times, Rossow
  amplification factors, a Dyn-style DDoS capacity model with retries, a DoH
  and ECH on-path observer, and seeded synthetic traffic (`Traffic`,
  `Packet`) for `detection`; a 16-entry history page, 16 gallery examples
  and 16 exercises.
