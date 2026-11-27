Exercises: cybersecuritykit.symmetric
=====================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work. The problems
follow the order of :doc:`the history page </history/symmetric_breakthroughs>`.

1. Shannon: diffusion needs the permutation
-------------------------------------------

From :doc:`/api/gallery/symmetric/foundations/plot_01_shannon_spn`. Replace
the bit permutation by the identity, keeping only S-boxes and key XORs.
Explain why the avalanche then stays at the one-round level however many
rounds you add.

.. dropdown:: Solution

   .. doctest::

      >>> sym = csk.symmetric
      >>> keys = sym.spn_round_keys(8, seed=1)
      >>> def no_permutation(x):
      ...     for k in keys[:-1]:
      ...         x = sym.spn_substitute(x ^ k)
      ...     return x ^ keys[-1]
      >>> {no_permutation(x) ^ no_permutation(x ^ 1) for x in range(1 << 16)} <= set(range(16))
      True

   Each 4-bit S-box acts on its own nibble and a key XOR changes no
   difference, so a difference that starts in one nibble stays in that
   nibble for every round: after eight rounds a flipped low bit still only
   changes the low four bits. The cipher is four independent 4-bit ciphers,
   each open to a 16-entry codebook. The permutation is what carries the
   output bits of one S-box into four different S-boxes of the next round.

2. Berlekamp-Massey: the complexity of a sum of LFSRs
-----------------------------------------------------

From :doc:`/api/gallery/symmetric/foundations/plot_02_lfsr_berlekamp_massey`.
Combine two registers of lengths 5 and 7 by XOR. Predict the linear
complexity of the sum, and confirm it with ``berlekamp_massey``.

.. dropdown:: Solution

   .. doctest::

      >>> a = sym.lfsr_sequence((0, 1, 0, 0, 1), (1, 0, 0, 0, 0), 200)
      >>> b = sym.lfsr_sequence((0, 0, 0, 0, 0, 1, 1), (1, 0, 0, 0, 0, 0, 0), 200)
      >>> [sym.berlekamp_massey(s).linear_complexity for s in (a, b)]
      [5, 7]
      >>> sym.berlekamp_massey([x ^ y for x, y in zip(a, b)]).linear_complexity
      12

   The sum satisfies the recurrence whose characteristic polynomial is the
   product of the two, of degree :math:`5 + 7 = 12`, and when the two
   polynomials are coprime (here both are primitive, of periods 31 and 127)
   no shorter register exists. XOR is linear, so combining registers linearly
   only adds their complexities; nonlinear combiners and filters are needed
   to push the complexity towards the length of the sequence.

3. Feistel: decryption for any round function
---------------------------------------------

From :doc:`/api/gallery/symmetric/foundations/plot_03_feistel_network`. Write
out two Feistel rounds by hand and show that decrypting with the keys in
reverse order recovers :math:`(L_0, R_0)` for any function :math:`F`.

.. dropdown:: Solution

   Encryption gives :math:`L_1 = R_0`, :math:`R_1 = L_0 \oplus F(R_0, K_1)`,
   then :math:`L_2 = R_1`, :math:`R_2 = R_0 \oplus F(R_1, K_2)`. Decryption
   computes the same round on the swapped halves with :math:`K_2` first:
   :math:`R_2 \oplus F(L_2, K_2) = R_0 \oplus F(R_1, K_2) \oplus F(R_1, K_2) = R_0`,
   and then :math:`L_2 \oplus F(R_0, K_1) = L_0`. Only :math:`F` is
   recomputed, never inverted, so it may be any function, even a constant:

   .. doctest::

      >>> F = lambda x, k: (x * x + k) % 256
      >>> def rounds(left, right, keys):
      ...     for k in keys:
      ...         left, right = right, left ^ F(right, k)
      ...     return right, left
      >>> rounds(*rounds(0x12, 0x5A, (7, 99)), (99, 7))
      (18, 90)

   ``rounds`` ends with the half swap that makes encryption and decryption
   the same function; :func:`~cybersecuritykit.symmetric.systems.feistel.feistel_decrypt`
   does the same.

4. DES: the complementation property
------------------------------------

From :doc:`/api/gallery/symmetric/standards/plot_04_des`. Use the
complementation property to test two keys, :math:`K` and :math:`\bar K`, with
a single encryption from one chosen-plaintext pair :math:`(P, C_1)`,
:math:`(\bar P, C_2)`.

.. dropdown:: Solution

   .. doctest::

      >>> mask = (1 << 64) - 1
      >>> secret, P = 0x133457799BBCDFF1 ^ mask, 0x0123456789ABCDEF
      >>> C1, C2 = sym.des_encrypt(P, secret), sym.des_encrypt(P ^ mask, secret)
      >>> def test(K):
      ...     C = sym.des_encrypt(P, K)
      ...     return C == C1, C == C2 ^ mask
      >>> test(0x133457799BBCDFF1)
      (False, True)

   Since :math:`E_{\bar K}(\bar P) = \overline{E_K(P)}`, one encryption
   :math:`C = E_K(P)` answers two questions: :math:`C = C_1` means the key is
   :math:`K`, and :math:`C = \bar C_2` means :math:`E_{\bar K}(P) = C_1`, so
   the key is :math:`\bar K`. Searching only keys with the first bit clear
   halves exhaustive search to :math:`2^{55}` encryptions.

5. Hellman: more tables
-----------------------

From :doc:`/api/gallery/symmetric/generic/plot_05_hellman_tradeoff`. Double
the number of tables while keeping the chains fixed. How do the coverage,
the memory and the online work change? Compare with :math:`T M^2 = N^2`.

.. dropdown:: Solution

   .. doctest::

      >>> one = sym.hellman_tables(key_bits=12, chains=16, chain_length=16, tables=16, seed=2026)
      >>> two = sym.hellman_tables(key_bits=12, chains=16, chain_length=16, tables=32, seed=2026)
      >>> round(one.coverage, 2), round(two.coverage, 2), round(1 - (1 - one.coverage) ** 2, 2)
      (0.57, 0.82, 0.82)

   The tables use independent reductions, so a key missed by one half is
   missed by the other with the same probability, and the coverage rises
   from :math:`c` to :math:`1 - (1 - c)^2`. Memory :math:`M = mr` and online
   work :math:`T = tr` both double. On the trade-off curve the attack is
   meant to cover the space, with :math:`r \approx t`, where
   :math:`TM^2 = N^2`; here the tables are still filling it, and each
   doubling buys less.

6. Meet in the middle against triple encryption
-----------------------------------------------

From :doc:`/api/gallery/symmetric/generic/plot_06_meet_in_the_middle`. Triple
encryption :math:`E_{K_3}(D_{K_2}(E_{K_1}(P)))` resists this attack only up
to :math:`2^{2k}` work. Describe the meet-in-the-middle split that achieves
it.

.. dropdown:: Solution

   Split after the first layer: :math:`E_{K_1}(P) = E_{K_2}(D_{K_3}(C))`.
   Tabulate the left side for all :math:`2^k` keys :math:`K_1`, then for all
   :math:`2^{2k}` pairs :math:`(K_2, K_3)` compute the right side and look it
   up, for about :math:`2^{2k}` work and :math:`2^k` memory:

   .. doctest::

      >>> k = 56
      >>> (2 ** (2 * k) + 2 ** k).bit_length() - 1, k
      (112, 56)

   So three-key Triple DES gives 112 bits of security, not 168, against
   :math:`2^{56}` memory. Two-key Triple DES (:math:`K_3 = K_1`) does no
   better than 112 bits either, and falls to chosen-plaintext attacks by
   Merkle and Hellman (1981) and van Oorschot and Wiener (1990) with less
   time and more data.

7. FIPS 81: error propagation in the modes
------------------------------------------

From :doc:`/api/gallery/symmetric/modes/plot_07_modes_ecb_penguin`. A bit
error in one CBC ciphertext block garbles how many plaintext blocks on
decryption, and which bits of them? Answer for CFB and OFB as well, and check
with :func:`~cybersecuritykit.symmetric.systems.modes.cbc_decrypt`.

.. dropdown:: Solution

   .. doctest::

      >>> cipher, iv, P = sym.des_cipher(0x133457799BBCDFF1), bytes(8), bytes(range(32))
      >>> def damaged(encrypt, decrypt):
      ...     C = bytearray(encrypt(cipher, iv, P))
      ...     C[9] ^= 1
      ...     Q = decrypt(cipher, iv, bytes(C))
      ...     return [i for i in range(32) if P[i] != Q[i]]
      >>> damaged(sym.cbc_encrypt, sym.cbc_decrypt)
      [8, 9, 10, 11, 12, 13, 14, 15, 17]
      >>> damaged(sym.cfb_encrypt, sym.cfb_decrypt)
      [9, 16, 17, 18, 19, 20, 21, 22, 23]
      >>> damaged(sym.ofb_encrypt, sym.ofb_decrypt)
      [9]

   In CBC the damaged block :math:`C_1` decrypts to garbage, all of
   :math:`P_1`, and the same flipped bit appears in :math:`P_2` because
   :math:`P_2 = D_K(C_2) \oplus C_1`; then the chain recovers. CFB is the
   mirror image: the flipped bit appears in :math:`P_1` and all of
   :math:`P_2` is garbled. OFB never feeds ciphertext back, so only the one
   bit flips. That is also why OFB and CTR let an attacker flip chosen
   plaintext bits: none of the modes is integrity protection.

8. Luby-Rackoff: three rounds against inverse queries
-----------------------------------------------------

From :doc:`/api/gallery/symmetric/foundations/plot_08_luby_rackoff`. Three
rounds resist chosen plaintexts but not chosen ciphertexts. Find a
distinguisher for three rounds that also queries the inverse permutation.

.. dropdown:: Solution

   Encrypt :math:`(L_1, R)` to :math:`(S_1, T_1)` and :math:`(L_2, R)` to
   :math:`(S_2, T_2)`, then decrypt
   :math:`(S_2, T_2 \oplus L_1 \oplus L_2)` to :math:`(L_3, R_3)`. Following
   the halves through the rounds, the second-round inputs cancel and
   :math:`R_3 = S_1 \oplus S_2 \oplus R` holds always, whatever the round
   functions, where a random permutation satisfies it with probability
   :math:`2^{-h}`:

   .. doctest::

      >>> keys = (0x3A, 0xC5, 0x17)
      >>> def E(L, R):
      ...     return divmod(sym.feistel_encrypt(L << 8 | R, keys, 8), 256)
      >>> def D(L, R):
      ...     return divmod(sym.feistel_decrypt(L << 8 | R, keys, 8), 256)
      >>> L1, L2, R = 0x11, 0x22, 0x5C
      >>> (S1, T1), (S2, T2) = E(L1, R), E(L2, R)
      >>> L3, R3 = D(S2, T2 ^ L1 ^ L2)
      >>> R3 == S1 ^ S2 ^ R
      True

   This is why Luby and Rackoff needed four rounds for a *strong*
   pseudorandom permutation, and why block ciphers, which are used to
   decrypt, have at least that many.

9. Differential cryptanalysis: another characteristic
-----------------------------------------------------

From :doc:`/api/gallery/symmetric/cryptanalysis/plot_09_differential_cryptanalysis`.
Find another three-round characteristic in the table and compute its
probability. Would it need more or fewer pairs than the one used here?

.. dropdown:: Solution

   .. doctest::

      >>> from fractions import Fraction
      >>> ddt = sym.difference_distribution_table(sym.HEYS_SBOX)
      >>> ddt[0xB][0x2], ddt[0x2][0x5], ddt[0xF][0x4], ddt[0x4][0x6]
      (8, 6, 6, 6)
      >>> [hex(sym.spn_permute(v)) for v in (0x0020, 0x0050, 0x0505)]
      ['0x20', '0x202', '0x505']
      >>> Fraction(8, 16) * Fraction(6, 16) * Fraction(6, 16) ** 2
      Fraction(27, 1024)
      >>> [hex(sym.spn_permute(v)) for v in (0x0400, 0x0600, 0x0660)]
      ['0x400', '0x440', '0x660']
      >>> Fraction(6, 16) ** 4
      Fraction(81, 4096)

   Shifting Heys's characteristic one S-box to the right gives
   :math:`\Delta P = \mathtt{00B0}`: :math:`S_{13}` sends B to 2
   (:math:`8/16`) and the permutation leaves :math:`\mathtt{0020}` in place;
   :math:`S_{23}` sends 2 to 5 (:math:`6/16`), giving :math:`\mathtt{0202}`;
   two more 2-to-5 transitions in round 3 reach
   :math:`\Delta U_4 = \mathtt{0505}`. The probability is again
   :math:`27/1024`, so it needs the same number of pairs, and it targets
   S-boxes :math:`S_{42}` and :math:`S_{44}`, the other two nibbles of the
   last round key. Starting from :math:`\mathtt{0F00}` instead,
   :math:`S_{12}` sends F to 4 and three more 4-to-6 transitions follow, all
   with probability :math:`6/16`, for :math:`81/4096`, about 25% lower; the
   number of pairs needed grows as :math:`1/p`, so it needs about
   :math:`4/3` as many.

10. Linear cryptanalysis: how much data
---------------------------------------

From :doc:`/api/gallery/symmetric/cryptanalysis/plot_10_linear_cryptanalysis`.
Rerun the attack with 200, 500 and 2000 known plaintexts and find roughly
where it starts to succeed. Compare with :math:`1/\varepsilon^2`.

.. dropdown:: Solution

   .. doctest::

      >>> def successes(n):
      ...     keys = [sym.spn_round_keys(4, seed=s) for s in range(20)]
      ...     return sum(sym.linear_attack(k, n, seed=i).partial_key == k[4] & 0x0F0F
      ...                for i, k in enumerate(keys))
      >>> [successes(n) for n in (500, 1000, 2000, 4000, 8000)]
      [0, 3, 7, 11, 15]

   With :math:`\varepsilon = 1/32`, :math:`1/\varepsilon^2 = 1024` is where
   the right key's bias first rises above the noise of :math:`2^8` wrong
   guesses, and the attack succeeds only occasionally; it is reliable over
   20 keys only at several times that, as Heys's estimate of about
   :math:`8/\varepsilon^2` and Matsui's success tables predict. The exact
   threshold depends on the key, because the biases of the rounds do not
   combine exactly as the piling-up lemma assumes.

11. CBC-MAC: a forgery from one message
---------------------------------------

From :doc:`/api/gallery/symmetric/modes/plot_11_cbc_mac_forgery`. Show that
raw CBC-MAC also allows a forgery from a single one-block message :math:`M`
with tag :math:`T`: find the tag of the two-block message
:math:`M \| (M \oplus T)` without querying it.

.. dropdown:: Solution

   The tag is :math:`E_K(E_K(M) \oplus M \oplus T) = E_K(T \oplus M \oplus T) = E_K(M) = T`:

   .. doctest::

      >>> cipher = sym.des_cipher(0x133457799BBCDFF1)
      >>> M = b"transfer"
      >>> T = sym.cbc_mac(cipher, M)
      >>> sym.cbc_mac(cipher, M + bytes(m ^ t for m, t in zip(M, T))) == T
      True
      >>> sym.cbc_mac(cipher, M, length_prefix=True) == sym.cbc_mac(
      ...     cipher, M + bytes(m ^ t for m, t in zip(M, T)), length_prefix=True)
      False

   The two-block message has the same tag as the one-block one, which is the
   extension forgery of the example with :math:`M_2 = M`. A length prefix
   makes no valid message a prefix of another, and the forgery fails.

12. Square: why the property stops at three rounds
--------------------------------------------------

From :doc:`/api/gallery/symmetric/cryptanalysis/plot_12_square_attack`. Why
does the property fail after four rounds? Follow one delta-set through
SubBytes, ShiftRows and MixColumns, marking each byte as constant,
all-different or balanced.

.. dropdown:: Solution

   Start with one all-different byte (A) and fifteen constants (C). SubBytes
   and AddRoundKey keep each byte's mark; ShiftRows moves bytes. Round 1's
   MixColumns turns the column holding A into four A bytes; round 2's
   ShiftRows spreads them over four columns and MixColumns makes all sixteen
   bytes A. Round 3's MixColumns mixes four A bytes into a byte that is no
   longer all-different but still *balanced* (B), since a XOR of linear maps
   of all-different bytes sums to zero over the set. Round 4's SubBytes is
   nonlinear, and a nonlinear map of a balanced byte is not balanced, so
   nothing is left to test unless the attacker undoes the last SubBytes by
   guessing a key byte, which is the attack:

   .. doctest::

      >>> key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
      >>> def sums(rounds):
      ...     return sym.integral_sums(
      ...         [sym.aes_encrypt(bytes([i]) + bytes(15), key, rounds) for i in range(256)])
      >>> sums(3) == bytes(16), sums(4) == bytes(16)
      (True, False)

   The reduced cipher omits MixColumns in its last round, as AES does, which
   does not affect balance.

13. Slide attacks: how many plaintexts
--------------------------------------

From :doc:`/api/gallery/symmetric/cryptanalysis/plot_13_slide_attack`. Why
does about :math:`2^{n/2}` known plaintexts give one slid pair? Count the
pairs and the probability that a given pair slides.

.. dropdown:: Solution

   With :math:`m` plaintexts there are about :math:`m^2` ordered pairs
   :math:`(P, P')`, and a given pair slides, :math:`P' = F_K(P)`, with
   probability :math:`2^{-n}` because :math:`F_K(P)` is one of :math:`2^n`
   blocks. The expected number of slid pairs is :math:`m^2 2^{-n}`, which
   is 1 at :math:`m = 2^{n/2}`:

   .. doctest::

      >>> n = 16
      >>> m = 2 ** (n // 2)
      >>> m * m / 2**n
      1.0

   For a Feistel cipher, choosing plaintexts with :math:`L' = R` makes
   half the condition hold for free, and about :math:`2^{n/4}` chosen
   plaintexts suffice; the attack's cost never depends on the number of
   rounds.

14. AES: inverting the key schedule
-----------------------------------

From :doc:`/api/gallery/symmetric/standards/plot_14_aes`. Show that the AES
key schedule is invertible: from the last round key alone rebuild the master
key, and check your answer with
:func:`~cybersecuritykit.symmetric.systems.aes.aes_master_key`.

.. dropdown:: Solution

   For AES-128 the words satisfy
   :math:`w_i = w_{i-4} \oplus g(w_{i-1})`, where :math:`g` is the identity
   except at multiples of 4, where it rotates, substitutes and adds a round
   constant. Rewritten as :math:`w_{i-4} = w_i \oplus g(w_{i-1})`, every
   earlier word follows from the four after it, so the last round key
   determines all of them:

   .. doctest::

      >>> key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
      >>> rk = sym.aes_key_expansion(key)
      >>> def g(word, i):
      ...     if i % 4:
      ...         return word
      ...     w = [sym.AES_SBOX[b] for b in word[1:] + word[:1]]
      ...     w[0] ^= (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)[i // 4 - 1]
      ...     return bytes(w)
      >>> words = [rk[10][j:j + 4] for j in range(0, 16, 4)]
      >>> for i in range(43, 3, -1):
      ...     words.insert(0, bytes(a ^ b for a, b in zip(words[3], g(words[2], i))))
      >>> b"".join(words[:4]) == key == sym.aes_master_key(rk[10], 10)
      True

   This is why the Square attack and the side-channel attacks that recover
   only the last round key recover the cipher key too.

15. FMS: why the key bytes come in order
----------------------------------------

From :doc:`/api/gallery/symmetric/cryptanalysis/plot_15_fms_wep`. Why does
the attack need the key bytes in order? What happens to the votes for
:math:`K[1]` if :math:`K[0]` is guessed wrong?

.. dropdown:: Solution

   The vote for :math:`K[A]` simulates the first :math:`A + 3` steps of the
   key schedule, which use the three IV bytes and :math:`K[0], \dots, K[A-1]`;
   only then are :math:`j_{A+2}` and :math:`S_{A+2}` known. With a wrong
   :math:`K[0]`, the simulated state for :math:`K[1]` is wrong, the formula
   returns unrelated values, and the votes spread almost uniformly over 256
   candidates, so the correct byte no longer stands out. A correct vote
   succeeds only about 5% of the time, so the right byte needs many weak IVs
   to lead, and an early error ruins every later byte. In practice an
   attacker keeps the few best candidates for each byte and backtracks,
   checking a full key against a captured packet. With every earlier byte
   right, a single packet per weak IV is enough here:

   .. doctest::

      >>> secret = b"\x0b\xad"
      >>> packets = [sym.wep_encrypt(iv, secret, b"\xaa") for iv in sym.fms_weak_ivs(2)]
      >>> result = sym.fms_attack(packets, 2)
      >>> result.key == secret, len(packets) == result.packets
      (True, True)

16. Padding oracle: encrypt-then-MAC
------------------------------------

From :doc:`/api/gallery/symmetric/modes/plot_16_padding_oracle`.
Encrypt-then-MAC stops this attack. Explain why, and why MAC-then-encrypt,
as in SSL 3.0 and early TLS, does not.

.. dropdown:: Solution

   With encrypt-then-MAC the receiver checks a MAC over the IV and
   ciphertext before decrypting. Every forged ciphertext fails that check,
   so the receiver answers "invalid" the same way whatever the padding would
   have been, and the oracle gives the attacker nothing:

   .. doctest::

      >>> import hmac, hashlib
      >>> mac_key, cipher = b"k" * 16, sym.aes_cipher(bytes(16))
      >>> iv = bytes(16)
      >>> C = sym.cbc_encrypt(cipher, iv, sym.pkcs7_pad(b"attack at dawn", 16))
      >>> tag = hmac.new(mac_key, iv + C, hashlib.sha256).digest()
      >>> forged = bytes([C[0] ^ 1]) + C[1:]
      >>> hmac.compare_digest(hmac.new(mac_key, iv + forged, hashlib.sha256).digest(), tag)
      False

   With MAC-then-encrypt the MAC is inside the ciphertext, so the receiver
   must decrypt and remove the padding before it can find and check the MAC.
   Padding errors and MAC errors then happen at different points, and even
   when both return the same message, the time taken differs, as Lucky
   Thirteen (2013) measured. POODLE (2014) exploited SSL 3.0, whose padding
   bytes are not checked at all.

17. GCM: how many hash keys
---------------------------

From :doc:`/api/gallery/symmetric/modes/plot_17_gcm_forbidden_attack`. Write
:math:`T_1 \oplus T_2` for two one-block messages under one nonce and show
that it is a polynomial of degree 2 in :math:`H`. How many candidate hash
keys can it have, and how does a third message narrow them?

.. dropdown:: Solution

   Both tags have the form :math:`T_i = C_i H^2 \oplus L H \oplus E_K(J_0)`
   with the same :math:`L` and :math:`E_K(J_0)`, so

   .. math::

      T_1 \oplus T_2 = (C_1 \oplus C_2) H^2 ,

   a polynomial of degree 2 in :math:`\mathrm{GF}(2^{128})`. With
   different message lengths the :math:`L` terms differ too and the
   polynomial is a general quadratic. A nonzero polynomial of degree
   :math:`d` over a field has at most :math:`d` roots, so at most two
   candidates remain. Here the polynomial is :math:`a H^2` with
   :math:`a = C_1 \oplus C_2`, and squaring is a bijection in
   characteristic 2, so the root is unique: divide by :math:`a` (its inverse
   is :math:`a^{2^{128} - 2}`) and take the square root
   :math:`y^{2^{127}}`:

   .. doctest::

      >>> mul = sym.gf128_multiply
      >>> def power(x, e):
      ...     r = 1 << 127
      ...     while e:
      ...         if e & 1:
      ...             r = mul(r, x)
      ...         x, e = mul(x, x), e >> 1
      ...     return r
      >>> H = 0x66E94BD4EF8A2C3B884CFA59CA342B2E
      >>> a = 0x0388DACE60B6A392F328C2B971B2FE78
      >>> difference = mul(a, mul(H, H))
      >>> power(mul(difference, power(a, 2**128 - 2)), 2**127) == H
      True

   In GCM's bit order the field's 1 is the integer :math:`2^{127}`.
   A third message under the same nonce gives another polynomial, and the
   true :math:`H` is a common root: taking the greatest common divisor, or
   testing each candidate's forged tag against the third pair, leaves one.

18. Sweet32: when to rekey
--------------------------

From :doc:`/api/gallery/symmetric/modes/plot_18_sweet32`. How many 64-bit
blocks, and how many gigabytes, give one expected collision? How often must
a TLS connection using a 64-bit cipher rekey to keep the probability of any
collision below :math:`2^{-20}`?

.. dropdown:: Solution

   Among :math:`N` blocks the expected number of colliding pairs is about
   :math:`N^2 / 2^{65}`, which is 1 at :math:`N = 2^{32.5}`, and a collision
   is likely from :math:`N = 2^{32}` blocks:

   .. doctest::

      >>> 2**32 * 8 / 2**30
      32.0
      >>> import math
      >>> blocks = math.isqrt(2 ** (65 - 20))
      >>> blocks, round(blocks * 8 / 2**20, 1)
      (5931641, 45.3)

   So 32 GiB of traffic under one key make a collision likely, and keeping
   the probability below :math:`2^{-20}` allows only :math:`2^{22.5}` blocks,
   about 45 MiB, before rekeying. That is why the Sweet32 authors and NIST
   (SP 800-67 Rev. 2) cap 3DES at :math:`2^{20}` blocks per key, and why
   browsers simply dropped 64-bit ciphers.
