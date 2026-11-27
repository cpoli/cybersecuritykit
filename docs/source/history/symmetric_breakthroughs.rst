Block ciphers, modes and their attacks: breakthroughs
=====================================================

.. include:: /_generated/nav/symmetric.rst

.. epigraph::

   "Two methods (other than recourse to ideal systems) suggest themselves for
   frustrating a statistical analysis. These we may call the methods of
   *diffusion* and *confusion*."
   -- Claude Shannon, *Communication Theory of Secrecy Systems*, 1949

A symmetric cipher uses one secret key to encrypt and decrypt. Since the
1970s the workhorse has been the block cipher, a keyed permutation of
fixed-size blocks, together with a *mode* that turns it into a way of
encrypting or authenticating whole messages. Both layers have failed many
times. The ciphers fell to attacks on their structure: differences, linear
approximations, balanced sets, repeated rounds. The modes fell to attacks
that left the cipher alone: repeated blocks, chained tags, padding errors,
reused nonces and birthday collisions.

This chronology traces the ideas behind :mod:`cybersecuritykit.symmetric`,
from Shannon's confusion and diffusion of 1949 to the Sweet32 attack of 2016.
Blocks are integers or ``bytes``, :math:`\oplus` is bitwise XOR, and
:math:`E_K` and :math:`D_K` are encryption and decryption under key
:math:`K`. Each entry states the problem, gives the mechanism and its key
equation, and links the code and a gallery example that reproduce it. DES,
AES, RC4 and GCM are implemented in full and checked against their published
vectors; the attacks run on reduced rounds, 16- and 24-bit toy blocks and
short keys, so every example runs in seconds. Topics shared with
blockchainkit, `the one-time pad
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#the-one-time-pad-and-perfect-secrecy>`__,
`the birthday attack
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#yuval-s-birthday-attack>`__
and `HMAC
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#hmac-keyed-hashing-done-right>`__,
are taught there in full and only summarized here.

.. contents:: Timeline
   :local:
   :depth: 1

1949 -- Shannon's confusion and diffusion
-----------------------------------------

Claude Shannon's wartime report, declassified as *Communication Theory of
Secrecy Systems*, proved that perfect secrecy needs a key as long as the
message, and then asked what a practical cipher with a short key should do.
His answer was to defeat statistics. *Diffusion* spreads each plaintext bit
over many ciphertext bits, so that redundancy in the message is dissipated;
*confusion* makes the relation between key and ciphertext as complex as
possible. He suggested getting both by alternating a weak nonlinear
substitution with a linear mixing step, a *product cipher*. In the
substitution-permutation network (SPN) form used ever since, round :math:`i`
is

.. math::

   x_{i+1} = P\bigl(S(x_i \oplus K_i)\bigr),

and good diffusion means that flipping one input bit flips each output bit
with probability close to :math:`1/2`, the *avalanche* criterion.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.spn.spn_encrypt`
is Heys's 16-bit SPN with four 4-bit S-boxes, and
:func:`cybersecuritykit.symmetric.systems.spn.avalanche` measures diffusion
by round. Shannon gave the principle, not this cipher; the network is the
standard teaching one from Heys's 2002 tutorial, too small to resist anything
but the attacks it is built to show.

*References:* C. E. Shannon, "Communication theory of secrecy systems",
*Bell System Technical Journal* 28(4), 656–715 (1949).
`DOI <https://doi.org/10.1002/j.1538-7305.1949.tb00928.x>`__.

.. minigallery:: ../../examples/symmetric/foundations/plot_01_shannon_spn.py

1969 -- Berlekamp-Massey and the linear complexity of LFSRs
-----------------------------------------------------------

Linear feedback shift registers are the cheapest keystream generators in
hardware: a register of :math:`L` bits outputs one bit per clock and feeds
back a XOR of some of its cells,

.. math::

   s_{j} = c_1 s_{j-1} \oplus c_2 s_{j-2} \oplus \dots \oplus c_L s_{j-L}.

Elwyn Berlekamp's 1968 algorithm for decoding BCH codes solves, as a step, a
system of exactly this shape. James Massey recast it in 1969 as *shift-register
synthesis*: given a sequence, find the shortest LFSR that produces it. The
algorithm reads one bit at a time and corrects the current register whenever
it mispredicts, in :math:`O(n^2)` operations. Its length :math:`L` is the
*linear complexity*, and :math:`2L` output bits determine the whole register.
So a keystream generator whose linear complexity is small is broken by its own
output; a random sequence has linear complexity close to :math:`n/2`.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.lfsr.lfsr_sequence`
runs a Fibonacci register and
:func:`cybersecuritykit.symmetric.systems.lfsr.berlekamp_massey` recovers the
shortest one with its complexity profile, over GF(2) only; Massey's algorithm
works over any field.

*References:* J. L. Massey, "Shift-register synthesis and BCH decoding", *IEEE
Transactions on Information Theory* 15(1), 122–127 (1969).
`DOI <https://doi.org/10.1109/TIT.1969.1054260>`__. E. R. Berlekamp,
*Algebraic Coding Theory*, McGraw-Hill (1968).

.. minigallery:: ../../examples/symmetric/foundations/plot_02_lfsr_berlekamp_massey.py

1973 -- Feistel's network and Lucifer
-------------------------------------

At IBM, Horst Feistel designed Lucifer around a structure that makes any round
function invertible. Split the block into halves and iterate

.. math::

   L_{i+1} = R_i, \qquad R_{i+1} = L_i \oplus F(R_i, K_i).

Decryption runs the same rounds with the subkeys in reverse order, because the
XOR cancels :math:`F` without :math:`F` being inverted. The designer can
therefore choose :math:`F` for confusion alone, and encryption and
decryption share one circuit. Feistel described the idea for a general
audience in *Scientific American* in 1973; DES, Blowfish, Twofish and many
others are Feistel ciphers.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.feistel.feistel_encrypt`
and :func:`cybersecuritykit.symmetric.systems.feistel.feistel_decrypt` run
the network on :math:`2h`-bit blocks with a rotated S-box round function, and
:func:`cybersecuritykit.symmetric.systems.feistel.feistel_cipher` wraps it as
a :class:`~cybersecuritykit.symmetric.core.base.BlockCipher`. This is not
Lucifer: the round function is a toy, chosen invertible so the slide attack
can recover its key.

*References:* H. Feistel, "Cryptography and computer privacy", *Scientific
American* 228(5), 15–23 (1973).
`DOI <https://doi.org/10.1038/scientificamerican0573-15>`__.

.. minigallery:: ../../examples/symmetric/foundations/plot_03_feistel_network.py

1977 -- DES
-----------

The National Bureau of Standards asked in 1973 for a public cipher to protect
unclassified government data. IBM's submission, a Lucifer descendant revised
with the NSA, became FIPS 46, the Data Encryption Standard, in January 1977.
It is a 16-round Feistel cipher on 64-bit blocks with a 56-bit key. The round
function expands the right half to 48 bits, adds a subkey, and passes the
result through eight 6-to-4-bit S-boxes and a permutation:

.. math::

   F(R, K_i) = P\bigl(S_1 \dots S_8(E(R) \oplus K_i)\bigr).

The S-boxes had been chosen, it emerged in 1994, to resist differential
cryptanalysis, then unpublished. The 56-bit key was criticized from the start
by Diffie and Hellman, and in 1998 the EFF's Deep Crack machine found a key by
exhaustive search in 56 hours.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.des.des_encrypt`
is the full cipher, checked against the FIPS 81 and SP 800-17 vectors, with an
optional reduced round count;
:func:`cybersecuritykit.symmetric.systems.des.des_cipher` wraps it as a
:class:`~cybersecuritykit.symmetric.core.base.BlockCipher`. It is pure
Python, about ten thousand blocks a second, so the attacks here target
smaller ciphers.

*References:* National Bureau of Standards, *Data Encryption Standard*, FIPS
PUB 46 (January 15, 1977).

.. minigallery:: ../../examples/symmetric/standards/plot_04_des.py

1980 -- Hellman's time-memory trade-off
---------------------------------------

Exhaustive search of an :math:`N`-key cipher costs :math:`N` encryptions per
attack; a full table of :math:`E_K(P_0)` for every key costs :math:`N` words
of memory. Martin Hellman found a middle way for a fixed chosen plaintext
:math:`P_0`. Let :math:`f(K) = R(E_K(P_0))`, with :math:`R` reducing a
ciphertext to a key, and store only the two ends of chains
:math:`K_0 \to f(K_0) \to \dots \to f^t(K_0)`. Given :math:`C = E_K(P_0)`,
iterate :math:`f` from :math:`R(C)` until an end point appears and rebuild
that chain from its start; a match that leads nowhere is a *false alarm*
caused by merging chains. With :math:`r` tables of :math:`m` chains of
length :math:`t`,

.. math::

   m t^2 \approx N, \qquad M = m r, \qquad T = t r, \qquad T M^2 = N^2 ,

so :math:`T = M = N^{2/3}`. Rainbow tables (Oechslin, 2003) are the same
idea with one reduction per chain position.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.hellman.hellman_tables`
runs the offline phase and
:func:`cybersecuritykit.symmetric.systems.hellman.hellman_attack` the online
phase against the toy SPN with keys of at most 16 bits; Hellman analyzed DES
with :math:`N = 2^{56}`.

*References:* M. E. Hellman, "A cryptanalytic time-memory trade-off", *IEEE
Transactions on Information Theory* 26(4), 401–406 (1980).
`DOI <https://doi.org/10.1109/TIT.1980.1056220>`__.

.. minigallery:: ../../examples/symmetric/generic/plot_05_hellman_tradeoff.py

1980 -- Modes of operation (FIPS 81) and the ECB penguin
--------------------------------------------------------

A block cipher encrypts one block; FIPS 81, published in December 1980,
standardized four ways to encrypt more. Electronic codebook (ECB) encrypts
each block on its own. Cipher block chaining (CBC) adds the previous
ciphertext block first,

.. math::

   C_i = E_K(P_i \oplus C_{i-1}), \qquad C_0 = \mathrm{IV},

and cipher feedback (CFB) and output feedback (OFB) use the cipher to make a
keystream. Counter mode (CTR) followed in SP 800-38A (2001). ECB is
deterministic block by block: equal plaintext blocks give equal ciphertext
blocks, and an encrypted bitmap still shows its picture, the "ECB penguin"
of later textbooks. The chaining modes need an unpredictable or unique IV to
hide that, and none of them authenticates anything.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.modes.ecb_encrypt`,
:func:`cybersecuritykit.symmetric.systems.modes.cbc_encrypt`,
:func:`cybersecuritykit.symmetric.systems.modes.cfb_encrypt`,
:func:`cybersecuritykit.symmetric.systems.modes.ofb_encrypt` and
:func:`cybersecuritykit.symmetric.systems.modes.ctr_encrypt` take any
:class:`~cybersecuritykit.symmetric.core.base.BlockCipher` and match the FIPS
81 and SP 800-38A vectors; CFB is full-block only, without FIPS 81's
:math:`k`-bit variants.

*References:* National Bureau of Standards, *DES Modes of Operation*, FIPS PUB
81 (December 2, 1980). M. Dworkin, *Recommendation for Block Cipher Modes of
Operation*, NIST SP 800-38A (2001).
`DOI <https://doi.org/10.6028/NIST.SP.800-38A>`__.

.. minigallery:: ../../examples/symmetric/modes/plot_07_modes_ecb_penguin.py

1981 -- Meet-in-the-middle against double encryption
----------------------------------------------------

If a 56-bit key is too short, encrypt twice with two keys. Ralph Merkle and
Martin Hellman showed that this buys almost nothing, extending an argument
Diffie and Hellman had made in 1977. From one known pair,

.. math::

   C = E_{K_2}(E_{K_1}(P)) \iff E_{K_1}(P) = D_{K_2}(C),

so tabulate the middle value for every :math:`K_1`, decrypt under every
:math:`K_2`, and keep the matches: :math:`2 \cdot 2^k` encryptions and
:math:`2^k` memory instead of :math:`2^{2k}` encryptions. A few further pairs
remove the false matches. The same paper analyzed triple encryption, whose
EDE form with two or three keys became Triple DES.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.mitm.meet_in_the_middle`
finds every key pair consistent with the given pairs for
:func:`cybersecuritykit.symmetric.systems.mitm.double_encrypt`, two layers of
the toy SPN with keys of at most 16 bits.

*References:* R. C. Merkle and M. E. Hellman, "On the security of multiple
encryption", *Communications of the ACM* 24(7), 465–467 (1981).
`DOI <https://doi.org/10.1145/358699.358718>`__.

.. minigallery:: ../../examples/symmetric/generic/plot_06_meet_in_the_middle.py

1988 -- Luby-Rackoff: a pseudorandom permutation from three rounds
------------------------------------------------------------------

Michael Luby and Charles Rackoff gave Feistel's construction its first proof.
If the round functions are independent pseudorandom functions, three rounds
give a pseudorandom permutation, indistinguishable from a random one by any
efficient attacker making chosen-plaintext queries, and four rounds give a
*strong* one that survives decryption queries too. Two rounds are not enough:
querying :math:`(L, R)` and :math:`(L', R)` gives outputs whose left halves
satisfy

.. math::

   Y_L \oplus Y'_L = L \oplus L',

which a random permutation does with probability :math:`2^{-n}`. The result
turned cipher design into reduction: a cipher is as good as its round
function, and attacks must exploit how real round functions differ from
random ones.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.luby_rackoff.luby_rackoff_distinguisher`
runs the two-query test against one to four rounds with random round
functions on 8-bit halves, and against a random permutation. The proof is
asymptotic; the example shows the advantage, not the bound.

*References:* M. Luby and C. Rackoff, "How to construct pseudorandom
permutations from pseudorandom functions", *SIAM Journal on Computing* 17(2),
373–386 (1988). `DOI <https://doi.org/10.1137/0217022>`__.

.. minigallery:: ../../examples/symmetric/foundations/plot_08_luby_rackoff.py

1990 -- Biham and Shamir's differential cryptanalysis
-----------------------------------------------------

Eli Biham and Adi Shamir followed differences instead of values. A round key
cancels in a XOR difference, so only the S-boxes decide how a difference
propagates, and each S-box sends input difference :math:`\Delta x` to output
difference :math:`\Delta y` with a probability read off its *difference
distribution table*:

.. math::

   p(\Delta x \to \Delta y) = \frac{\#\{x : S(x) \oplus S(x \oplus \Delta x) = \Delta y\}}{2^m}.

Chaining likely entries through all but the last round gives a
*characteristic*. Encrypt many pairs with the input difference, guess the
last round key bits, partially decrypt, and count how often the predicted
difference appears; the right guess stands out. Their attack broke DES
reduced to 15 rounds faster than exhaustive search, and the full 16 rounds in
:math:`2^{47}` chosen plaintexts.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.differential.difference_distribution_table`
builds the table and
:func:`cybersecuritykit.symmetric.systems.differential.differential_attack`
recovers 8 bits of the last round key of the 4-round Heys SPN with his
three-round characteristic of probability :math:`27/1024`, not a DES
characteristic.

*References:* E. Biham and A. Shamir, "Differential cryptanalysis of DES-like
cryptosystems", *Advances in Cryptology -- CRYPTO '90*, LNCS 537, 2–21
(1991). `DOI <https://doi.org/10.1007/3-540-38424-3_1>`__. H. M. Heys, "A
tutorial on linear and differential cryptanalysis", *Cryptologia* 26(3),
189–221 (2002). `DOI <https://doi.org/10.1080/0161-110291890885>`__.

.. minigallery:: ../../examples/symmetric/cryptanalysis/plot_09_differential_cryptanalysis.py

1993 -- Matsui's linear cryptanalysis
-------------------------------------

Mitsuru Matsui attacked DES with known plaintext alone. An S-box satisfies a
linear relation :math:`a \cdot x = b \cdot S(x)` between input and output
bits for a fraction :math:`1/2 + \varepsilon` of inputs, and the *piling-up
lemma* combines :math:`k` independent relations into one whose bias is

.. math::

   \varepsilon = 2^{k-1} \prod_{i=1}^{k} \varepsilon_i .

Approximate all but the last round this way, guess the last round key bits,
partially decrypt each known pair, and keep the guess for which the relation
holds with the largest bias; about :math:`1/\varepsilon^2` pairs are needed.
Matsui broke full DES with :math:`2^{43}` known plaintexts, the first attack
on it to be run in practice (1994, on twelve workstations).

*Implementation:* :func:`cybersecuritykit.symmetric.systems.linear.linear_approximation_table`
builds the table and :func:`cybersecuritykit.symmetric.systems.linear.linear_attack`
recovers 8 bits of the last round key of the Heys SPN with a three-round
approximation of bias :math:`1/32`, not Matsui's DES approximations.

*References:* M. Matsui, "Linear cryptanalysis method for DES cipher",
*Advances in Cryptology -- EUROCRYPT '93*, LNCS 765, 386–397 (1994).
`DOI <https://doi.org/10.1007/3-540-48285-7_33>`__.

.. minigallery:: ../../examples/symmetric/cryptanalysis/plot_10_linear_cryptanalysis.py

1994 -- CBC-MAC and its variable-length forgery
-----------------------------------------------

Banks had authenticated messages with CBC-MAC since the 1980s (ANSI X9.9):
CBC-encrypt with a zero IV and keep the last block. Mihir Bellare, Joe Kilian
and Phillip Rogaway gave the first proof that it is a secure MAC, but only for
messages of one fixed length. The restriction is real. From a one-block
message :math:`M_1` with tag :math:`T_1` and a message
:math:`M_2 = B_1 \| \dots \| B_n` with tag :math:`T_2`,

.. math::

   \mathrm{MAC}\bigl(M_1 \,\|\, (B_1 \oplus T_1) \,\|\, B_2 \| \dots \| B_n\bigr) = T_2 ,

because the spliced block cancels :math:`T_1` and restarts the chain.
Prefixing the length, or encrypting the last block again as in CMAC, makes
the message space prefix-free and stops the splice. HMAC, which builds a MAC
from a hash function instead, is taught in blockchainkit.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.mac.cbc_mac`
computes raw or length-prefixed CBC-MAC with any
:class:`~cybersecuritykit.symmetric.core.base.BlockCipher`, and
:func:`cybersecuritykit.symmetric.systems.mac.cbc_mac_forge` builds the
splice; CMAC is not implemented.

*References:* M. Bellare, J. Kilian and P. Rogaway, "The security of cipher
block chaining", *Advances in Cryptology -- CRYPTO '94*, LNCS 839, 341–358
(1994). `DOI <https://doi.org/10.1007/3-540-48658-5_32>`__.

.. minigallery:: ../../examples/symmetric/modes/plot_11_cbc_mac_forgery.py

1997 -- The Square (integral) attack on reduced AES
---------------------------------------------------

Joan Daemen, Lars Knudsen and Vincent Rijmen published the block cipher
Square together with its best attack, and the attack carried over to its
successor Rijndael, now AES. Take a *delta-set* :math:`\Lambda` of 256
plaintexts that agree in fifteen bytes and take every value in the
sixteenth. After three rounds every byte of the state is *balanced*:

.. math::

   \bigoplus_{x \in \Lambda} E^{(3)}_K(x)_j = 0 \quad \text{for every byte } j.

Against four rounds, guess one byte of the last round key, undo the last
SubBytes for that byte over the 256 ciphertexts, and keep the guesses whose
sum is zero; a second delta-set removes the false survivors. Each key byte is
found separately, so the work is :math:`16 \cdot 2^8` guesses per set, and
the invertible key schedule gives the master key.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.square.integral_sums`
checks the property and :func:`cybersecuritykit.symmetric.systems.square.square_attack`
recovers a 4-round AES-128 key from a chosen-plaintext oracle. The paper
attacks six rounds of Square with extra guessed rounds; the four-round case
here is the core.

*References:* J. Daemen, L. Knudsen and V. Rijmen, "The block cipher Square",
*Fast Software Encryption -- FSE '97*, LNCS 1267, 149–165 (1997).
`DOI <https://doi.org/10.1007/BFb0052343>`__.

.. minigallery:: ../../examples/symmetric/cryptanalysis/plot_12_square_attack.py

1999 -- Biryukov and Wagner's slide attack
------------------------------------------

Adding rounds defeats differential and linear attacks, whose probabilities
shrink round by round. Alex Biryukov and David Wagner found an attack whose
cost does not depend on the number of rounds at all, against ciphers whose
rounds are identical. If every round is :math:`F_K` and a pair satisfies
:math:`P' = F_K(P)`, the pair *slides*: since :math:`E = F_K^r` commutes with
:math:`F_K`,

.. math::

   C' = F_K(C).

For a Feistel cipher the slid condition is visible in the halves,
:math:`L' = R` on the inputs and :math:`R'_C = L_C` on the outputs, and with
:math:`2^{n/2}` known plaintexts one slid pair is expected by the birthday
paradox. The pair gives one round's input and output, and so the round key.
The defence is a key schedule that makes the rounds differ.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.slide.slide_attack`
recovers the repeated round key of the toy Feistel cipher on 16-bit blocks
from known plaintexts, for any number of rounds. The paper's targets, such as
TREYFER and a variant of DES, are not implemented.

*References:* A. Biryukov and D. Wagner, "Slide attacks", *Fast Software
Encryption -- FSE '99*, LNCS 1636, 245–259 (1999).
`DOI <https://doi.org/10.1007/3-540-48519-8_18>`__.

.. minigallery:: ../../examples/symmetric/cryptanalysis/plot_13_slide_attack.py

2001 -- Rijndael becomes AES
----------------------------

NIST's open competition for a DES successor, announced in 1997, ended with
FIPS 197 in November 2001: Rijndael, by Joan Daemen and Vincent Rijmen, on
128-bit blocks with 128-, 192- and 256-bit keys. It is an SPN on a
:math:`4 \times 4` byte state. SubBytes inverts each byte in
:math:`\mathrm{GF}(2^8)` and applies an affine map,

.. math::

   S(x) = A\,x^{-1} \oplus \mathtt{0x63},

ShiftRows and MixColumns spread every byte over the state within two rounds,
and the *wide trail strategy* proves that every four-round differential or
linear trail crosses at least 25 active S-boxes. Bounds of this kind, rather
than resistance to known attacks, were new in a standard.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.aes.aes_encrypt`
and :func:`cybersecuritykit.symmetric.systems.aes.aes_decrypt` are the full
cipher for all three key sizes, checked against the FIPS 197 vectors, with an
optional reduced round count for the attacks, and
:func:`cybersecuritykit.symmetric.systems.aes.aes_cipher` wraps it as a
:class:`~cybersecuritykit.symmetric.core.base.BlockCipher`. Table lookups make
it leak timing, as real software AES once did; it is not constant-time.

*References:* National Institute of Standards and Technology, *Advanced
Encryption Standard (AES)*, FIPS PUB 197 (November 26, 2001).
`DOI <https://doi.org/10.6028/NIST.FIPS.197>`__.

.. minigallery:: ../../examples/symmetric/standards/plot_14_aes.py

2001 -- Fluhrer-Mantin-Shamir on RC4 and WEP
--------------------------------------------

WEP, the first Wi-Fi encryption, ran the RC4 stream cipher under
:math:`\mathrm{IV} \| K`: a 3-byte per-packet IV sent in the clear, then the
shared key. Scott Fluhrer, Itsik Mantin and Adi Shamir showed that RC4's key
scheduling leaks key bytes through the first output byte when the key's
first bytes are known. An IV of the form :math:`(A + 3, 255, X)` makes the
first output byte :math:`z_1` depend, with probability about
:math:`e^{-3} \approx 5\%`, only on the state after step :math:`A + 3`, so

.. math::

   K[A] = S^{-1}_{A+3}[z_1] - j_{A+2} - S_{A+2}[A+3] \pmod{256},

and the first plaintext byte is the known SNAP header ``0xAA``. Votes over a
few million packets recover the key byte by byte. Stubblefield, Ioannidis and
Rubin ran the attack on a real network within weeks, and WEP was replaced by
WPA.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.rc4.rc4_keystream`
is RC4, checked against RFC 6229;
:func:`cybersecuritykit.symmetric.systems.rc4.wep_encrypt` builds simulated
WEP packets and :func:`cybersecuritykit.symmetric.systems.rc4.fms_attack`
votes for the key. The packets are generated in memory, one per weak IV, so
the attack needs about a thousand packets instead of millions; no radio is
involved.

*References:* S. Fluhrer, I. Mantin and A. Shamir, "Weaknesses in the key
scheduling algorithm of RC4", *Selected Areas in Cryptography -- SAC 2001*,
LNCS 2259, 1–24 (2001). `DOI <https://doi.org/10.1007/3-540-45537-X_1>`__.

.. minigallery:: ../../examples/symmetric/cryptanalysis/plot_15_fms_wep.py

2002 -- Vaudenay's padding oracle
---------------------------------

CBC needs whole blocks, so messages are padded, and in PKCS #7 the last
:math:`p` bytes all equal :math:`p`. Serge Vaudenay showed that a receiver
which reports whether the padding of a decrypted message is valid, by an
error code or by its timing, decrypts anything for the attacker. Since
:math:`P_i = D_K(C_i) \oplus C_{i-1}`, the attacker sends :math:`C_i` behind
a forged block :math:`C'_{i-1}`. The padding is valid, ending in ``01``,
exactly when

.. math::

   C'_{i-1}[n-1] = D_K(C_i)[n-1] \oplus \mathtt{0x01},

which takes at most 256 queries and reveals the last byte of
:math:`D_K(C_i)`; the rest of the block follows byte by byte. The attack
broke SSL/TLS, IPsec and ASP.NET deployments for a decade (Lucky Thirteen,
POODLE) and is why padding is checked only after a MAC over the ciphertext,
in encrypt-then-MAC order.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.padding_oracle.make_padding_oracle`
simulates the leaky receiver around any
:class:`~cybersecuritykit.symmetric.core.base.BlockCipher`, and
:func:`cybersecuritykit.symmetric.systems.padding_oracle.padding_oracle_attack`
decrypts with it. The oracle is a function call, not a network service.

*References:* S. Vaudenay, "Security flaws induced by CBC padding --
applications to SSL, IPSEC, WTLS...", *Advances in Cryptology -- EUROCRYPT
2002*, LNCS 2332, 534–545 (2002).
`DOI <https://doi.org/10.1007/3-540-46035-7_35>`__.

.. minigallery:: ../../examples/symmetric/modes/plot_16_padding_oracle.py

2006 -- Joux's forbidden attack on GCM nonce reuse
--------------------------------------------------

Galois/Counter Mode, by David McGrew and John Viega, encrypts in counter mode
and authenticates with GHASH, a polynomial evaluated at the hash key
:math:`H = E_K(0^{128})` in :math:`\mathrm{GF}(2^{128})`. For a one-block
ciphertext :math:`C` without associated data,

.. math::

   T = C H^2 \oplus L H \oplus E_K(J_0),

where :math:`L` encodes the lengths and :math:`J_0` is derived from the
nonce. In comments to NIST on the draft standard, Antoine Joux pointed out
that two messages under one nonce share :math:`E_K(J_0)`: adding their tags
cancels it and leaves a polynomial in :math:`H` whose roots include the hash
key. With :math:`H`, the attacker forges valid tags for any ciphertext under
that nonce, and the repeated keystream lets him choose the plaintext. SP
800-38D (2007) made nonce uniqueness a hard requirement; Böck and others
found repeated GCM nonces on live TLS servers in 2016.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.gcm.gcm_encrypt`
is AES-128-GCM with 96-bit nonces, checked against McGrew and Viega's test
cases, and :func:`cybersecuritykit.symmetric.systems.gcm.gcm_forbidden_attack`
recovers :math:`H` from two one-block messages by solving the resulting
quadratic directly, rather than factoring a general polynomial over
:math:`\mathrm{GF}(2^{128})` as longer messages require.

*References:* A. Joux, "Authentication failures in NIST version of GCM",
comments to NIST (2006).
`PDF <https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf>`__.
D. A. McGrew and J. Viega, "The security and performance of the
Galois/Counter Mode (GCM) of operation", *INDOCRYPT 2004*, LNCS 3348,
343–355 (2004). `DOI <https://doi.org/10.1007/978-3-540-30556-9_27>`__.

.. minigallery:: ../../examples/symmetric/modes/plot_17_gcm_forbidden_attack.py

2016 -- Sweet32: birthday attacks on 64-bit blocks
--------------------------------------------------

The birthday bound was textbook knowledge: among :math:`N` random
:math:`n`-bit blocks about :math:`N^2 / 2^{n+1}` collide, so a 64-bit block
cipher should not encrypt much more than :math:`2^{32}` blocks under one key.
Karthikeyan Bhargavan and Gaëtan Leurent showed that browsers and VPNs did
exactly that with 3DES and Blowfish. In CBC two equal ciphertext blocks give

.. math::

   C_i = C_j \implies P_i \oplus P_j = C_{i-1} \oplus C_{j-1},

so a secret repeated in every request, such as an HTTP cookie, leaks whenever
it collides with a known block. They recovered cookies from about 785 GB of
HTTPS traffic, and 3DES was deprecated in TLS and OpenVPN. The birthday
bound itself is taught in blockchainkit.

*Implementation:* :func:`cybersecuritykit.symmetric.systems.sweet32.sweet32_attack`
encrypts interleaved secret and known blocks in CBC with any
:class:`~cybersecuritykit.symmetric.core.base.BlockCipher` and uses the
collisions. A 24-bit toy Feistel block stands in for 64 bits, so a few
thousand blocks replace hundreds of gigabytes.

*References:* K. Bhargavan and G. Leurent, "On the practical (in-)security of
64-bit block ciphers: collision attacks on HTTP over TLS and OpenVPN",
*ACM CCS 2016*, 456–467 (2016).
`DOI <https://doi.org/10.1145/2976749.2978423>`__.

.. minigallery:: ../../examples/symmetric/modes/plot_18_sweet32.py
