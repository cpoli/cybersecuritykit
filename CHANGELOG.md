# Changelog

## [Unreleased]

### Changed

- Building the documentation runs only the new gallery examples and those that ran code
  changed since; the other plots are reused.
- CI runs only the tests affected by a push or pull request (`docs/affected_tests.py`),
  on Linux. Every test, with coverage and on macOS too, runs nightly and before a
  release, which is not published if one fails.

### Fixed

- The documentation homepage declares the site root, not `/index.html`, as
  its canonical URL, `og:url` and sitemap entry, so search engines can
  index the address that other sites link to.

## [0.2.0] - 2026-12-27

The first full release: thirteen subpackages covering 219 breakthroughs, with 222 gallery
examples, and an exercise and history page for each subpackage. Everything is simulated.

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
- `symmetric`: a Heys SP network, LFSRs with Berlekamp-Massey, Feistel
  networks, DES and AES in full (FIPS vectors) with reduced rounds, RC4, the
  FIPS 81 and SP 800-38A modes, CBC-MAC and AES-GCM behind a stable
  `BlockCipher` interface, and the attacks on them: Hellman's time-memory
  trade-off, meet-in-the-middle, the Luby-Rackoff distinguisher,
  differential, linear, Square and slide cryptanalysis, the CBC-MAC forgery,
  Fluhrer-Mantin-Shamir on simulated WEP, Vaudenay's padding oracle, Joux's
  GCM nonce-reuse forgery and Sweet32; an 18-entry history page, 18 gallery
  examples and 18 exercises.
- `privacy`: Warner's randomized response, query-set-size control and the
  tracker, Dinur-Nissim and census-block reconstruction, Sweeney linkage,
  k-anonymity, l-diversity and t-closeness, Narayanan-Shmatikov sparse-data
  de-anonymization, Homer's genomic-mixture test, membership inference with
  shadow models, the Laplace and exponential mechanisms, advanced
  composition, Rényi DP, RAPPOR and DP-SGD with a moments accountant, all on
  synthetic, seeded data; a 17-entry history page, 17 gallery examples and
  17 exercises.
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
- `detection`: Aho-Corasick and Boyer-Moore signature matching, Snort-like
  rules over simulated traffic, Polygraph's token, conjunction and
  subsequence signatures, Denning's statistical profiles on synthetic audit
  trails, Forrest's system-call n-grams, isolation forests, ROC curves and
  the binormal model, Axelsson's base-rate fallacy, Wang-Zhang-Shin SYN-FIN
  CUSUM, Jung et al.'s threshold random walk, Bro-style connection events
  and policies, honeypot decoys, Ptacek-Newsham overlap evasion with
  normalization, Valdes-Skinner alert correlation, and McHugh's and Sommer
  and Paxson's evaluation pitfalls, all over `network`'s synthetic traffic;
  a 17-entry history page, 17 gallery examples and 17 exercises.
- `software`: a toy 16-bit VM with an assembler, a toy libc and switchable
  mitigations (canaries, W^X, ASLR, coarse CFI); the Anderson overflow, the
  fingerd exploit, Aleph One's NOP sleds, return-into-libc, format-string
  leaks and writes, ROP with gadget search, ASLR brute force and a
  Heartbleed-style over-read; random and coverage-guided fuzzing, King's
  symbolic execution and DART concolic testing; SQL injection on a toy query
  language and reflected XSS on a toy template engine; a 17-entry history
  page, 17 gallery examples and 17 exercises.
- `protocols`: toy RSA with PKCS #1 v1.5 and Bleichenbacher's padding-oracle
  attack, Diffie-Hellman with baby-step giant-step and the man in the middle,
  Needham-Schroeder with Denning-Sacco replay, Kerberos tickets and
  authenticators, Bellare-Rogaway reflection and matching conversations, a
  Dolev-Yao closure, BAN logic, Lowe's attack with a breadth-first model
  checker, EKE against offline dictionary attacks, SIGMA against identity
  misbinding, SSL cipher-suite rollback, TLS renegotiation splicing, Logjam,
  Signal's X3DH and double ratchet, KRACK key reinstallation and a TLS 1.3
  handshake with its downgrade sentinel, all on simulated transcripts; a
  17-entry history page, 18 gallery examples and 18 exercises.
- `sidechannel`: Kocher's timing attack on Montgomery square-and-multiply,
  Brumley-Boneh remote timing against RSA-CRT, Bernstein's AES cache-timing
  attack, Lucky Thirteen on simulated TLS CBC records, simple, differential
  and correlation power analysis on simulated traces, template attacks,
  Boolean masking with second-order CPA, the ISW AND gadget with an
  exhaustive probing check, TVLA fixed-versus-random t-tests,
  Boneh-DeMillo-Lipton and Lenstra fault attacks on RSA-CRT, Giraud-style
  AES differential fault analysis, van Eck raster reconstruction,
  Song-Wagner-Tian keystroke timing and Genkin-Shamir-Tromer acoustic
  cryptanalysis, all against toy devices; a 15-entry history page, 16
  gallery examples and 16 exercises.
- Landing pages: README and docs index with a logo, a hero figure and one
  bullet and figure per subpackage; start-here, quickstart and glossary
  pages; `notebooks/quickstart.ipynb` (Colab); three cross-domain doctested
  tutorials ("One password's life", "From frequency analysis to side
  channels", "Anatomy of an incident"); and a consolidated
  `napoleon_type_aliases` table in `docs/source/conf.py`.
