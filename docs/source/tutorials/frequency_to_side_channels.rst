From frequency analysis to side channels
========================================

For a thousand years, ciphers were broken through the statistics of their
output. Modern block ciphers removed those statistics, and attacks moved to
the way ciphers are used and to what the hardware leaks. This tutorial follows
that path through :mod:`cybersecuritykit.classical`,
:mod:`cybersecuritykit.symmetric` and :mod:`cybersecuritykit.sidechannel`.

.. doctest::

   >>> text = ("the messenger rode north through the night carrying word that the "
   ...         "fort had fallen and that the garrison would need fresh horses "
   ...         "before the snow closed the pass and no rider could reach the "
   ...         "valley until spring")

1. One alphabet: al-Kindi
-------------------------

A Caesar shift moves every letter by the same amount, so the ciphertext keeps
English's letter frequencies, just shifted. Al-Kindi's treatise (c. 850)
describes matching them. ``break_shift_cipher`` scores all 26 shifts with the
chi-squared statistic against English:

.. doctest::

   >>> c = csk.classical.shift_encrypt(text, 3)
   >>> broken = csk.classical.break_shift_cipher(c)
   >>> broken.shift, broken.plaintext[:12]
   (3, 'THEMESSENGER')

2. Many alphabets: Kasiski and Friedman
---------------------------------------

Vigenère's cipher cycles through several shifts, flattening the frequencies.
Friedman's index of coincidence (1922) measures how flat they are: about
0.066 for English and 0.038 for uniform letters.

.. doctest::

   >>> v = csk.classical.vigenere_encrypt(text, "CIPHER")
   >>> csk.classical.index_of_coincidence(v) < csk.classical.index_of_coincidence(c)
   True
   >>> csk.classical.coincidence_profile(v).best_period
   6
   >>> csk.classical.kasiski_examination(v).likely_period
   6

Both Friedman's statistic and Kasiski's repeated fragments (1863) find the
period. Every sixth letter was then shifted by the same amount, so each column
falls to al-Kindi's method:

.. doctest::

   >>> csk.classical.break_vigenere(v, 6).key
   'CIPHER'

3. No statistics left: AES
--------------------------

Shannon (1949) asked for *diffusion*: each output bit should depend on every
input bit. A good block cipher flips about half its 128 output bits when one
input bit changes. With a single round, AES has not yet diffused:

.. doctest::

   >>> key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
   >>> aes = csk.symmetric.aes_cipher(key)
   >>> def full(x):
   ...     return int.from_bytes(aes.encrypt(x.to_bytes(16, "big")), "big")
   >>> def one_round(x):
   ...     block = csk.symmetric.aes_encrypt(x.to_bytes(16, "big"), key, rounds=1)
   ...     return int.from_bytes(block, "big")
   >>> round(csk.symmetric.avalanche(full, 128, samples=20).mean_flipped)
   64
   >>> round(csk.symmetric.avalanche(one_round, 128, samples=20).mean_flipped)
   4

Frequency analysis has nothing to work with in the full cipher's output.

4. Breaking the usage: modes and padding oracles
------------------------------------------------

A block cipher encrypts 16 bytes. Electronic codebook mode encrypts each
block separately, so equal blocks still show; CBC chains each block into the
next:

.. doctest::

   >>> msg = b"ATTACK AT DAWN!!" * 3 + b"retreat at dusk."
   >>> csk.symmetric.repeated_blocks(csk.symmetric.ecb_encrypt(aes, msg), 16)
   2
   >>> csk.symmetric.repeated_blocks(csk.symmetric.cbc_encrypt(aes, bytes(16), msg), 16)
   0

CBC still leaks if the receiver reveals whether padding was valid. Vaudenay
(2002) showed that such an oracle decrypts a ciphertext byte by byte, at most
256 queries per byte, without the key:

.. doctest::

   >>> iv = bytes(range(16))
   >>> ct = csk.symmetric.cbc_encrypt(aes, iv, csk.symmetric.pkcs7_pad(b"PIN 4071", 16))
   >>> found = csk.symmetric.padding_oracle_attack(csk.symmetric.make_padding_oracle(aes), iv, ct, 16)
   >>> found.plaintext, found.queries
   (b'PIN 4071', 548)

5. Breaking the hardware: power analysis
----------------------------------------

Kocher, Jaffe and Jun (1999) measured the power a smart card drew while
encrypting. The first round of AES computes ``SBOX[plaintext ^ key]``, and the
power depends on the Hamming weight of that byte. Correlation power analysis
tries all 256 values of one key byte and keeps the one whose predictions best
match the simulated traces:

.. doctest::

   >>> traces = csk.sidechannel.aes_power_traces(key, 200, seed=1)
   >>> result = csk.sidechannel.cpa_attack(traces, 0)
   >>> hex(result.key_byte), result.rank(key[0])
   ('0x2b', 0)
   >>> csk.sidechannel.cpa_attack(traces.head(10), 0).rank(key[0]) > 0
   True

Two hundred traces give the key byte; ten are not enough. The attack is still
statistics, as al-Kindi's was, but over power measurements rather than
letters.

What this shows
---------------

* Statistics break any cipher that preserves them
  (:doc:`/history/classical_breakthroughs`).
* A strong cipher can still be misused (:doc:`/history/symmetric_breakthroughs`).
* Its implementation can leak the key (:doc:`/history/sidechannel_breakthroughs`).
  Masking and constant-time code, the defences, are in the same subpackage.
