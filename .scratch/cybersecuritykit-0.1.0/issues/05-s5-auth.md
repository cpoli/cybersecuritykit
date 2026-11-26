# 05: S5 auth domain

**What to build:** Learners can study authentication end to end on synthetic corpora: salted hashing and crypt(3), bcrypt and Argon2-style cost and memory hardness, dictionary, PCFG and rainbow-table cracking, guessing metrics and Zipf fits, Lamport hash chains, CHAP, HOTP/TOTP with clock drift, honeywords, biometric FAR/FRR, and WebAuthn origin binding. User stories 29-31.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

Context: the spec (`../spec.md`); candidate breakthroughs in PLAN.md; conventions in CLAUDE.md.

- [x] `csk.auth.__all__` exposes the breakthrough APIs; every result is a frozen dataclass; inputs go through the shared validators; randomness is explicitly seeded
- [x] Library code is stdlib-only; plots take `ax=None` and return the Axes; the package contract test still passes
- [x] Tests through the public API only (breakthrough-API, boundary-case and visualizer tests, as in blockchainkit); 100% statement and branch coverage, no exclusions; published vectors where they exist
- [x] History page with an epigraph and at least 15 breakthroughs in the house form; every `[check]` date verified against its primary source; unfaithful candidates replaced, not faked
- [x] One gallery example per breakthrough (title names it, seeded, bounded, asserts, final exercise cell); no example shared between entries
- [x] API page and exercise page (doctested, solutions in dropdowns) filled in
- [x] Scope rule holds: toy targets only, `.test` names and RFC 5737 addresses for anything host-like
- [x] Overlaps with blockchainkit cross-link instead of re-teaching
- [x] ruff, mypy strict, pytest, doctests and a clean nitpicky `make html` / `make doctest` all pass
- [x] CHANGELOG entry added (re-read the file first); PLAN.md progress note and ROADMAP R2 tick for this domain
- [x] HOTP and TOTP pass the RFC 4226 and RFC 6238 test vectors
- [x] No real password lists; corpora are generated from seeded models
- [x] Argon2/scrypt entries cross-link blockchainkit's PBKDF2/scrypt
