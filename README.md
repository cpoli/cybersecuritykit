<p align="center">
  <img src="https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/cybersecuritykit_logo.png" alt="cybersecuritykit logo" width="180">
</p>

# cybersecuritykit

| | |
|:--|:-:|
| Quality | [![License](https://img.shields.io/github/license/cpoli/cybersecuritykit)](https://github.com/cpoli/cybersecuritykit/blob/main/LICENSE) [![CI](https://github.com/cpoli/cybersecuritykit/actions/workflows/ci.yml/badge.svg)](https://github.com/cpoli/cybersecuritykit/actions/workflows/ci.yml) [![Coverage](https://badgen.net/badge/coverage/100%25/green)](#development) |
| Documentation | [![Docs](https://badgen.net/badge/docs/cpoli.github.io%2Fcybersecuritykit/blue)](https://cpoli.github.io/cybersecuritykit/) |
| Code style | [![Ruff](https://badgen.net/badge/code%20style/ruff/purple)](https://github.com/astral-sh/ruff) |
| Try it online | [![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/cpoli/cybersecuritykit/blob/main/notebooks/quickstart.ipynb) [![JupyterLite](https://jupyterlite.rtfd.io/en/latest/_static/badge.svg)](https://cpoli.github.io/cybersecuritykit/lite/lab/) |

**Cybersecurity, understood through simulated experiments.**
cybersecuritykit is a Python toolkit for learning and teaching how attacks and
defences work, from al-Kindi's frequency analysis to lattice-based encryption.
Each idea is followed from its history and mathematics to a small, typed,
inspectable implementation, a figure, and an experiment you can change. Every
subpackage's documentation walks through the field's breakthroughs in
historical order, 219 of them in all, each linked to the code and the gallery
example that reproduce it.

![A Caesar shift keeping English's letter frequencies, an AES key byte recovered from power traces, and worm containment as an epidemic, all drawn with cybersecuritykit](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_hero.png)

- **For students:** break Vigenère with the index of coincidence, decrypt a
  CBC message through a padding oracle, pull an AES key out of power traces,
  smash a stack and chain gadgets on a toy machine, crack a password file,
  re-identify an "anonymous" table, and watch a worm saturate an address
  space, in a few lines each.
- **For instructors:** thirteen subpackages, one consistent API, 222 gallery
  examples (each downloadable as a notebook or runnable in the browser),
  exercise pages with worked solutions, and cross-domain tutorials.
- **Honest about its limits:** toy keys, variable-time arithmetic, a toy
  virtual machine, and synthetic packets, logs, traces and people keep the
  mechanism visible.

> **Everything is simulated.** Nothing in the package opens a socket, scans a
> host, or runs an exploit against a real system, and worms are epidemic
> models, not code that spreads. This is teaching software: never use it to protect real secrets.

`import cybersecuritykit` loads only the standard library. Matplotlib and NumPy
are used only by each subpackage's `visualizers`.

```bash
pip install cybersecuritykit   # Python 3.10+
```

Conventionally imported as `csk`:

```python
import cybersecuritykit as csk

# al-Kindi: a shift cipher falls to letter frequencies.
ciphertext = csk.classical.shift_encrypt("attack the eastern gate at dawn", 3)
assert csk.classical.break_shift_cipher(ciphertext).shift == 3

# Kocher, Jaffe and Jun: AES's first key byte from 200 simulated power traces.
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
traces = csk.sidechannel.aes_power_traces(key, 200, seed=1)
assert csk.sidechannel.cpa_attack(traces, 0).key_byte == key[0]

# Axelsson: a 99%-accurate detector at a base rate of 1 in 100,000.
alarm = csk.detection.bayesian_detection_rate(1e-5, 0.99, 1e-4)
assert alarm.p_intrusion_given_alarm < 0.1  # nine alarms in ten are false
```

The [quickstart notebook](https://github.com/cpoli/cybersecuritykit/blob/main/notebooks/quickstart.ipynb)
breaks a cipher, cracks a password file, recovers a key byte and stops a
worm in about ten minutes. Open it in Colab using the badge above.

## Subpackages

- [`cybersecuritykit.classical`](https://cpoli.github.io/cybersecuritykit/api/gallery/classical/) -- al-Kindi's frequency analysis, Alberti, Vigenère and Kasiski, Playfair, Vernam and the two-time pad, ADFGVX, Friedman's index of coincidence, Hill, Enigma with Rejewski's characteristics and Turing's bombe, Tutte's break of Lorenz, Shannon's perfect secrecy and unicity distance, hill climbing, and the Zodiac 340. 16 breakthroughs.

  ![Letter frequencies, the index of coincidence, and a hill-climbing break](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_classical.png)

- [`cybersecuritykit.symmetric`](https://cpoli.github.io/cybersecuritykit/api/gallery/symmetric/) -- confusion and diffusion, LFSRs and Berlekamp-Massey, Feistel networks and DES, Hellman's time-memory trade-off, modes of operation and the ECB penguin, meet-in-the-middle, Luby-Rackoff, differential and linear cryptanalysis, CBC-MAC forgery, the Square and slide attacks, AES, RC4 and WEP, padding oracles, GCM nonce reuse, and Sweet32. 18 breakthroughs.

  ![The avalanche effect, an ECB pattern, and Sweet32 birthday collisions](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_symmetric.png)

- [`cybersecuritykit.pqc`](https://cpoli.github.io/cybersecuritykit/api/gallery/pqc/) -- information-set decoding, McEliece and Niederreiter, Winternitz, XMSS and SPHINCS signatures, LLL, multivariate C* and oil and vinegar, Shor's period finding and Grover's search, Ajtai's lattices, NTRU, learning with errors and its ring and module forms, Fiat-Shamir with aborts, Kyber, and the break of Rainbow. 18 breakthroughs.

  ![Shor's period distribution, Grover's success probability, and an LLL-reduced basis](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_pqc.png)

- [`cybersecuritykit.protocols`](https://cpoli.github.io/cybersecuritykit/api/gallery/protocols/) -- Diffie-Hellman and the man in the middle, Needham-Schroeder and Lowe's attack, Denning-Sacco replay, Dolev-Yao, Kerberos, BAN logic, EKE, matching conversations, SSL 3.0 negotiation, Bleichenbacher's oracle, SIGMA, renegotiation, FREAK and Logjam, Signal's X3DH and double ratchet, KRACK, and TLS 1.3. 17 breakthroughs.

  ![A Needham-Schroeder sequence diagram, Bleichenbacher's interval narrowing, and ratchet compromise](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_protocols.png)

- [`cybersecuritykit.auth`](https://cpoli.github.io/cybersecuritykit/api/gallery/auth/) -- one-way password storage, salt and crypt(3), Lamport's hash chains, dictionary and rainbow-table cracking, iris codes and FAR/FRR, CHAP, bcrypt, HOTP and TOTP, PCFG guessing, composition policies, guessing metrics, honeywords, Argon2, Zipf's law in passwords, and WebAuthn. 17 breakthroughs.

  ![Dictionary cracking curves, Argon2's memory trade-off, and biometric FAR/FRR](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_auth.png)

- [`cybersecuritykit.access`](https://cpoli.github.io/cybersecuritykit/api/gallery/access/) -- capabilities, the access matrix and the reference monitor, Bell-LaPadula and Biba, Saltzer and Schroeder, HRU's undecidable safety, take-grant, noninterference, the Orange Book, Clark-Wilson, the confused deputy, the Chinese wall, RBAC, trust management, ABAC, and Zanzibar. 17 breakthroughs.

  ![An access matrix, the Bell-LaPadula lattice, and RBAC scaling](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_access.png)

- [`cybersecuritykit.software`](https://cpoli.github.io/cybersecuritykit/api/gallery/software/) -- unchecked-length overflows, symbolic execution, the fingerd overflow, random and coverage-guided fuzzing, stack smashing, return-into-libc and ROP, canaries, SQL injection, format strings, cross-site scripting, ASLR, W^X, control-flow integrity, concolic testing, and Heartbleed, all on a toy virtual machine. 17 breakthroughs.

  ![A toy-VM memory map, stack-smash success, and ASLR brute-force attempts](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_software.png)

- [`cybersecuritykit.sidechannel`](https://cpoli.github.io/cybersecuritykit/api/gallery/sidechannel/) -- Van Eck emanations, timing attacks on modular exponentiation, RSA-CRT faults and DFA, simple, differential and correlation power analysis, masking and the probing model, keystroke timing, template attacks, remote and cache timing, TVLA, Lucky Thirteen, and acoustic cryptanalysis. 15 breakthroughs.

  ![Timing margins per key bit, CPA and DPA key rank, and a TVLA test](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_sidechannel.png)

- [`cybersecuritykit.malware`](https://cpoli.github.io/cybersecuritykit/api/gallery/malware/) -- von Neumann's self-reproducing automaton, Cohen's undecidability of detection, the Morris worm, epidemic thresholds on random and scale-free networks, Melissa, Code Red, Slammer, hit-list scanning, the two-factor model, virus throttling, containment, Samy, Storm, Conficker, Mirai, and WannaCry's kill switch, all as epidemic models. 17 breakthroughs.

  ![Containment strategies, the Morris worm's load, and scan redundancy](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_malware.png)

- [`cybersecuritykit.network`](https://cpoli.github.io/cybersecuritykit/api/gallery/network/) -- ARP poisoning, TCP sequence prediction, forged RIP routes, packet filters and rule anomalies, SYN floods and SYN cookies, port scans, Smurf, IP traceback, backscatter, Kaminsky's DNS poisoning, BGP hijacks, ZMap, amplification, DDoS capacity, and DNS over HTTPS, on simulated host stacks. 16 breakthroughs.

  ![A SYN flood, amplification factors, and a BGP prefix hijack](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_network.png)

- [`cybersecuritykit.detection`](https://cpoli.github.io/cybersecuritykit/api/gallery/detection/) -- ROC curves, Aho-Corasick and Boyer-Moore matching, Denning's IDS model, honeypots, system-call self, insertion and evasion, Bro and Snort, the base-rate fallacy, the DARPA evaluation critique, alert correlation, SYN-FIN CUSUM, threshold random walk, Polygraph, isolation forests, and the closed-world problem. 17 breakthroughs.

  ![An ROC curve, the base-rate fallacy, and a CUSUM alarm](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_detection.png)

- [`cybersecuritykit.privacy`](https://cpoli.github.io/cybersecuritykit/api/gallery/privacy/) -- randomized response, trackers, linkage on quasi-identifiers, k-anonymity, l-diversity and t-closeness, Dinur-Nissim reconstruction, the Laplace and exponential mechanisms, the Netflix de-anonymization, DNA-mixture membership, composition, RAPPOR, DP-SGD, membership inference, Rényi DP, and census reconstruction. 17 breakthroughs.

  ![Randomized response, Laplace releases, and membership-inference scores](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_privacy.png)

- [`cybersecuritykit.risk`](https://cpoli.github.io/cybersecuritykit/api/gallery/risk/) -- fault trees, annualized loss expectancy, attack trees and graphs, windows of vulnerability, Gordon-Loeb, interdependent security and free riding, CVSS, cyber-insurance, FAIR, Stackelberg security games, rejected security advice, the kill chain, Bayesian attack graphs, heavy-tailed breaches, and EPSS. 17 breakthroughs.

  ![The Gordon-Loeb investment curve, a FAIR loss exceedance curve, and the kill chain](https://raw.githubusercontent.com/cpoli/cybersecuritykit/main/docs/source/_static/images/readme_risk.png)

Hashes, elliptic curves, signatures (including Lamport's), commitments, zero
knowledge and PBKDF2/scrypt live in the sibling package
[blockchainkit](https://cpoli.github.io/blockchainkit/); cybersecuritykit
links to it rather than teaching them twice.

## Learn

- [Start here](https://cpoli.github.io/cybersecuritykit/start_here.html): the ideas, with one
  imaginary password and no prerequisites.
- [Quickstart](https://cpoli.github.io/cybersecuritykit/quickstart.html): install, then one attack
  from each of four domains.
- Tutorials across subpackages: [one password's life](https://cpoli.github.io/cybersecuritykit/tutorials/one_passwords_life.html),
  [from frequency analysis to side channels](https://cpoli.github.io/cybersecuritykit/tutorials/frequency_to_side_channels.html),
  and [anatomy of an incident](https://cpoli.github.io/cybersecuritykit/tutorials/anatomy_of_an_incident.html).
- [Exercises](https://cpoli.github.io/cybersecuritykit/exercises/index.html): worked solutions, checked by
  every documentation build.
- [History](https://cpoli.github.io/cybersecuritykit/history/index.html): the breakthroughs, each with
  plain-language explanation, mathematics, primary references, and its own experiment.
- [Glossary](https://cpoli.github.io/cybersecuritykit/glossary.html): the terms, in plain language.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
pytest --cov=cybersecuritykit --cov-branch      # 100% statement and branch coverage, enforced
pytest --doctest-modules cybersecuritykit --ignore-glob="*/tests/*"
ruff check . && ruff format --check .
mypy                                            # strict
cd docs && MPLBACKEND=Agg make html && MPLBACKEND=Agg make doctest
```

The documentation build runs every gallery example and every code line in
the tutorials and exercise solutions, and treats warnings as errors. The README
figures are regenerated with `python docs/make_readme_figure.py` and
`python docs/make_readme_subpackage_figures.py`. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Related toolkits

cybersecuritykit belongs to a family of Python toolkits for learning and
teaching, built the same way:

- [blockchainkit](https://github.com/cpoli/blockchainkit) -- cryptography and blockchains
- [chemistrykit](https://github.com/cpoli/chemistrykit) -- computational chemistry
- [earthsciencekit](https://github.com/cpoli/earthsciencekit) -- Earth-system science
- [engineeringkit](https://github.com/cpoli/engineeringkit) -- computational engineering
- [financialkit](https://github.com/cpoli/financialkit) -- quantitative finance
- [mathematicskit](https://github.com/cpoli/mathematicskit) -- computational mathematics
- [physicskit](https://github.com/cpoli/physicskit) -- computational physics
- [tbkit](https://github.com/cpoli/tbkit) -- tight-binding models, band topology and quantum transport

## License

MIT. See [LICENSE](LICENSE).
