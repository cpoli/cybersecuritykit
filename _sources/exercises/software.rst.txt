Exercises: cybersecuritykit.software
====================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work. The problems
follow the order of :doc:`the history page </history/software_breakthroughs>`.
In the solutions, ``sw`` is :mod:`cybersecuritykit.software` and ``M`` its
:class:`~cybersecuritykit.software.core.base.Mitigations`.

.. testsetup::

   import math

   sw = csk.software
   M = sw.Mitigations

1. Anderson: the shortest overflow
----------------------------------

From :doc:`/api/gallery/software/overflows/plot_01_anderson_overflow`. Find
the shortest input that still sets the flag, and show that any nonzero ninth
byte works. What does a length byte of 255 do to the monitor?

.. dropdown:: Solution

   .. doctest::

      >>> monitor = sw.monitor_target()
      >>> [sw.run(monitor, bytes([9]) + b"A" * 8 + bytes([b])).shell_command for b in (1, 7, 255)]
      [b'supervisor', b'supervisor', b'supervisor']
      >>> sw.run(monitor, bytes([9]) + b"A" * 8 + bytes([0])).outcome
      'exit'
      >>> sw.run(monitor, bytes([255]) + b"A" * 255).reason
      'segmentation fault: write at 0x3024'

   The shortest attack is ten bytes: the length 9, eight bytes of padding and
   one byte for ``privileged``. The monitor tests the flag for zero, so any
   other value grants the privilege, and a zero ninth byte leaves it clear. A
   length of 255 makes the monitor write far past its data: here it runs off
   the end of the mapped data region and faults, and on Anderson's machine it
   would have overwritten whatever lay beyond.

2. King: a sum that crashes
---------------------------

From :doc:`/api/gallery/software/bug_finding/plot_02_king_symbolic_execution`.
Write a toy program that aborts when ``in[0] + in[1] == 300``, find the
crashing input with symbolic execution, and count the byte pairs that
satisfy the condition.

.. dropdown:: Solution

   .. doctest::

      >>> program = sw.assemble('''
      ... main:
      ...     MOVI r0, xy
      ...     MOVI r1, 2
      ...     READ r0, r1
      ...     MOVI r0, xy
      ...     LDB r1, r0
      ...     MOVI r2, 1
      ...     ADD r0, r2
      ...     LDB r2, r0
      ...     ADD r1, r2
      ...     MOVI r0, 300
      ...     SUB r1, r0
      ...     JNZ r1, done
      ...     ABORT
      ... done:
      ...     HALT
      ... .data
      ... xy: .zero 2
      ... ''')
      >>> [(p.outcome, list(p.example)) for p in sw.symbolic_execute(program, 2)]
      [('abort', [45, 255]), ('exit', [0, 0])]
      >>> sum(1 for a in range(256) for b in range(256) if a + b == 300)
      211

   The program has two paths, and the solver returns one input for each.
   :math:`a + b = 300` with bytes :math:`a, b \le 255` needs
   :math:`a \ge 45`, and each :math:`a` in :math:`45, \dots, 255` fixes
   :math:`b`, so 211 of the 65,536 pairs crash: about one random input in
   311, but a single solver call.

3. Morris: an inexact return address
------------------------------------

From :doc:`/api/gallery/software/overflows/plot_03_morris_worm_fingerd`.
Change the return address by up to 2 bytes either way. Which shifts still
reach ``SHELL``, and why does a NOP sled make the attack tolerant of such
errors?

.. dropdown:: Solution

   .. doctest::

      >>> size = sw.FINGERD_BUFFER
      >>> buffer = sw.STACK_TOP - 6 - size
      >>> code = sw.shellcode(size, 0)
      >>> for d in (-2, -1, 1, 2):
      ...     request = code.ljust(size + 2, b"A") + (buffer + d).to_bytes(2, "little") + b"\n"
      ...     result = sw.run(sw.fingerd_target(), request)
      ...     print(d, result.outcome, result.shell_command)
      -2 fault None
      -1 fault None
      1 fault None
      2 shell b''

   Landing before the code or inside an instruction decodes garbage and the
   VM faults with an illegal instruction. A shift of 2 lands on the next
   whole instruction, skipping the ``GETSP`` that finds the string, so
   ``SHELL`` runs on the wrong address and records an empty command. The
   worm had to know the exact address. A sled of :math:`s` one-byte NOPs in
   front of the code turns every landing point in the sled into a correct
   start, so the guess may be off by up to :math:`s` bytes.

4. Miller: how often random input crashes fingerd
-------------------------------------------------

From :doc:`/api/gallery/software/bug_finding/plot_04_miller_random_fuzzing`.
Estimate :math:`p` for the toy fingerd when inputs have uniform length in
``1..100``, compare it with the observed rate, and find how many random
inputs give a 99% chance of at least one crash.

.. dropdown:: Solution

   .. doctest::

      >>> T = next(n for n in range(1, 101) if sw.run(sw.fingerd_target(), b"A" * n).crashed)
      >>> T
      35
      >>> p = (100 - T + 1) / 100 * (255 / 256) ** T
      >>> round(p, 3)
      0.576
      >>> sw.random_fuzz(sw.fingerd_target(), trials=1000, max_length=100, seed=1).crashes
      557
      >>> math.ceil(math.log(0.01) / math.log(1 - p))
      6

   The daemon crashes once a line of at least 35 bytes reaches the return
   address, which 66 of the 100 lengths do; but ``GETS`` stops at the first
   newline, and each random byte is one with probability :math:`1/256`, so
   the line must also avoid ``\n`` in its first 35 bytes. That gives
   :math:`p \approx 0.58`, against 0.557 observed in 1,000 runs. Then
   :math:`1 - (1 - p)^N \ge 0.99` needs :math:`N = 6` inputs: bugs like
   fingerd's are exactly the ones Miller's fuzz found at once.

5. Aleph One: the longest sled
------------------------------

From :doc:`/api/gallery/software/overflows/plot_05_aleph_one_stack_smashing`.
The toy buffer holds 64 bytes and the shellcode with its string takes 19.
What is the longest possible sled, and what jitter can it absorb with
certainty?

.. dropdown:: Solution

   .. doctest::

      >>> s = sw.SMASH_BUFFER - len(sw.shellcode(sw.SMASH_BUFFER, 0))
      >>> s
      45
      >>> sw.stack_smash(sled_length=s, jitter=s, trials=200, seed=1996).success_rate
      1.0
      >>> r = sw.stack_smash(sled_length=s, jitter=s + 8, trials=200, seed=1996)
      >>> r.success_rate, round(r.expected_rate, 3)
      (0.84, 0.852)

   The sled can fill every byte the shellcode leaves: :math:`64 - 19 = 45`.
   Aiming at its first byte, any shift :math:`d \le 45` still lands in the
   sled, so a jitter of up to 45 bytes always succeeds, and beyond that the
   rate falls as :math:`(s + 1)/(J + 1)`. Real exploits put the sled in an
   environment variable instead, where it can be thousands of bytes long.

6. Solar Designer: what stops return-into-libc
----------------------------------------------

From :doc:`/api/gallery/software/code_reuse/plot_06_return_into_libc`. Which
mitigation stops the attack, and at which instruction?

.. dropdown:: Solution

   .. doctest::

      >>> for name, m in [("canary", M(canary=True)), ("W^X", M(wx=True)), ("CFI", M(cfi=True))]:
      ...     result = sw.return_into_libc(m)
      ...     print(name, result.outcome, result.reason)
      canary fault stack smashing detected: the canary changed
      W^X shell SHELL ran b'/bin/sh'
      CFI fault CFI: return to 0x4006 does not match the shadow stack

   W^X does not help: the attack runs only code that is already executable.
   The canary stops it at ``main``'s ``CHECK``, before the ``RET``, because
   the overflow had to cross the canary slot. CFI stops it at the ``RET``
   itself, which returns to ``system`` instead of the address the shadow
   stack recorded. ASLR stops it only probabilistically; see exercise 11.

7. StackGuard: attacks that never touch the canary
--------------------------------------------------

From :doc:`/api/gallery/software/defences/plot_07_stackguard_canaries`.
Which of the package's attacks never touch the canary slot, and so succeed
with canaries on?

.. dropdown:: Solution

   .. doctest::

      >>> sw.function_pointer_attack("system", M(canary=True)).shell_command
      b'/bin/sh'
      >>> sw.format_string_write(M(canary=True)).shell_command
      b'admin'

   The function-pointer attack overflows a name buffer into the ``handler``
   pointer next to it, so control is hijacked by a ``CALLR`` before any
   return. The format-string write uses ``%n`` to change data directly
   through a planted address. Anderson's monitor and Heartbleed's over-read
   do not touch a return address either. Canaries guard one word; data next
   to a buffer is unprotected.

8. rain.forest.puppy: logging in as bob
---------------------------------------

From :doc:`/api/gallery/software/web/plot_08_sql_injection`. Without knowing
any password, log in as ``bob``: write a password field that selects only
bob's row from the vulnerable page.

.. dropdown:: Solution

   .. doctest::

      >>> attack = sw.login("x", "' OR name = 'bob")
      >>> attack.sql
      "SELECT name, role FROM users WHERE name = 'x' AND password = '' OR name = 'bob'"
      >>> attack.user, attack.rows
      ('bob', (('bob', 'user'),))
      >>> sw.login("x", "' OR name = 'bob", parameterized=True).user is None
      True

   ``AND`` binds tighter than ``OR``, so the condition reads
   :math:`(\text{name} = x \wedge \text{password} = \text{''}) \vee
   \text{name} = \text{bob}`: the first part is false for every row and the
   second picks bob. The final quote of the page's template closes the
   attacker's ``'bob`` string, so no comment is needed. Bound parameters make
   the whole field one password string, which matches nobody.

9. Newsham: defeating canaries and ASLR at once
-----------------------------------------------

From :doc:`/api/gallery/software/leaks/plot_09_format_string_attacks`. With
the leaked canary and return address known, which parts of a
return-into-libc request change and which stay the same?

.. dropdown:: Solution

   .. doctest::

      >>> m = M(canary=True, aslr_bits=8)
      >>> canary = sw.format_string_leak(sw.CANARY_SLOT, m, 2000)
      >>> ret = sw.format_string_leak(sw.CANARY_SLOT + 1, m, 2000)
      >>> layout = sw.run(sw.format_string_target(), b"", m, 2000).layout
      >>> canary == layout.canary, hex(ret), hex(layout.libc_base)
      (True, '0x4195', '0x4190')
      >>> slide = ret - (sw.LIBC_BASE + 5)
      >>> hex(sw.toy_libc().address("system") + slide), hex(sw.toy_libc().address("binsh") + slide)
      ('0x4196', '0x41ae')

   The return address points 5 bytes into ``_start`` in libc, so subtracting
   its unrandomized value gives the slide (here 0x190) that ASLR applied to
   all of libc. The attacker rebuilds the request with the slid addresses
   of ``system`` and ``"/bin/sh"`` and writes the leaked canary back into
   its slot, so ``CHECK`` passes. The padding and the layout of the request
   stay the same. The leak and the overflow must hit the same process: a
   server that re-randomizes per request, or a fresh canary per run, breaks
   the link.

10. CERT: escaping is not enough everywhere
-------------------------------------------

From :doc:`/api/gallery/software/web/plot_10_cross_site_scripting`. Render
``<a href="{{ url }}">`` with ``autoescape=True`` and the value
``javascript:steal()``: does escaping stop it, and what check would?

.. dropdown:: Solution

   .. doctest::

      >>> sw.render('<a href="{{ url }}">', {"url": "javascript:steal()"}, autoescape=True)
      '<a href="javascript:steal()">'

   No: the value contains none of the five escaped characters, so it passes
   through unchanged, and clicking the link runs the script. Escaping
   protects the HTML structure, not the meaning of a URL. A URL attribute
   needs its own check, an allow-list of schemes such as ``https:`` and
   ``mailto:``, which is why template engines encode by context and why
   browsers added Content Security Policy.

11. Shacham: brute-forcing 16 bits
----------------------------------

From :doc:`/api/gallery/software/defences/plot_11_pax_aslr`. With 16 bits of
randomization and about 200 attempts per second, how long does a brute force
take on average, and how many bits push the expected time past a year?

.. dropdown:: Solution

   .. doctest::

      >>> sw.expected_attempts(16) / 200
      163.8425
      >>> year = 365 * 24 * 3600
      >>> next(b for b in range(16, 64) if (2**b + 1) / 2 / 200 > year)
      34

   About 164 seconds; Shacham et al. measured 216 seconds on average against
   Apache, close to this estimate. Each extra bit doubles the time, and 34
   bits push the mean past a year at that rate, which 32-bit address spaces
   could not provide but 64-bit ones can.

12. W^X: code reuse and JIT compilers
-------------------------------------

From :doc:`/api/gallery/software/defences/plot_12_wx_non_executable_memory`.
Show that W^X stops code injection but not code reuse, and explain why a JIT
compiler clashes with W^X.

.. dropdown:: Solution

   .. doctest::

      >>> sw.fingerd_attack(M(wx=True)).mitigation
      'wx'
      >>> sw.rop_attack(M(wx=True)).shell_command
      b'/bin/sh'

   The fingerd shellcode lives on the stack, which W^X maps ``rw-``, so
   fetching it faults. The ROP chain only writes addresses into the stack
   and executes bytes already in ``r-x`` libc, so W^X never sees an
   executable write. A JIT compiler writes machine code and then runs it,
   which needs a page that is writable and executable at once; JITs either
   flip permissions between the two phases or map the same memory twice,
   once writable and once executable.

13. CFI: the fine-grained rule
------------------------------

From :doc:`/api/gallery/software/defences/plot_13_control_flow_integrity`. A
fine-grained CFI would allow ``handler`` to point only at functions with
``greet``'s type. Why does that stop the call to ``system``, and why do real
deployments often settle for the coarse rule?

.. dropdown:: Solution

   .. doctest::

      >>> sw.function_pointer_attack("system", M(cfi=True)).shell_command
      b'/bin/sh'
      >>> sw.function_pointer_attack("shell_call", M(cfi=True)).mitigation
      'cfi'

   Coarse CFI accepts any ``ENTRY`` label, and ``system`` has one, so the
   hijacked pointer passes. A rule keyed on the call site's type would give
   ``handler`` only the functions with ``greet``'s signature, and ``system``
   is not one. Computing those sets needs the whole program's types,
   including indirect calls through casts, shared libraries and callbacks,
   and a wrong set breaks working programs; coarse labels are cheap,
   compatible and still stop jumps into the middle of functions and gadgets.

14. DART: one run per magic byte
--------------------------------

From :doc:`/api/gallery/software/bug_finding/plot_14_dart_concolic_testing`.
Run concolic testing on ``magic_target(b"CSK!")`` and count its runs. Why
does it need exactly one run per magic byte plus one?

.. dropdown:: Solution

   .. doctest::

      >>> result = sw.concolic_test(sw.magic_target(b"CSK!"), 4)
      >>> len(result.inputs), result.crash
      (5, b'CSK!')

   The parser compares the bytes in order and stops at the first mismatch.
   The first random run almost surely fails at byte 0; negating that branch
   gives an input with the right first byte, which then fails at byte 1, and
   so on. Each run fixes one more byte, so four magic bytes need four solved
   runs after the random one: five runs, where random testing would need
   about :math:`256^4` inputs.

15. Shacham: a shorter chain
----------------------------

From :doc:`/api/gallery/software/code_reuse/plot_15_return_oriented_programming`.
Build a chain that reaches ``SHELL`` with ``"/bin/sh"`` using only
``POP r0; RET`` and ``shell_call``, and test it against the toy fingerd.

.. dropdown:: Solution

   .. doctest::

      >>> libc = sw.toy_libc()
      >>> pop_r0 = next(g.address for g in sw.find_gadgets(libc) if g.text == "POP r0; RET")
      >>> hex(pop_r0)
      '0x4017'
      >>> words = (pop_r0, libc.address("binsh"), libc.address("shell_call"))
      >>> chain = b"".join(w.to_bytes(2, "little") for w in words)
      >>> request = b"A" * (sw.FINGERD_BUFFER + 2) + chain + b"\n"
      >>> sw.run(sw.fingerd_target(), request, M(wx=True)).shell_command
      b'/bin/sh'

   ``POP r0; RET`` starts one byte into ``pop_pop_ret``, an unintended
   gadget. It loads the next stack word, the address of ``"/bin/sh"``, into
   ``r0`` and returns to ``shell_call``, the ``SHELL r0`` inside ``system``.
   Three words replace the five of the package's chain, which builds the
   address with ``ADD`` instead of loading it; both run with W^X on.

16. AFL: executions against magic length
----------------------------------------

From :doc:`/api/gallery/software/bug_finding/plot_16_afl_coverage_fuzzing`.
Repeat the guided campaign for magic strings of 1 to 4 bytes. Is the growth
in executions to the first crash closer to linear or to :math:`256^k`?

.. dropdown:: Solution

   .. doctest::

      >>> [sw.coverage_fuzz(sw.magic_target(b"CSK!"[:k]), seed=1).first_crash_at for k in range(1, 5)]
      [26, 1142, 2688, 3564]

   Roughly linear: each extra byte costs on the order of a thousand
   executions, the :math:`256 \cdot m` of guessing one byte while the corpus
   keeps the earlier ones, where blind guessing would multiply the cost by
   256 per byte (:math:`256^4 \approx 4.3 \times 10^9`). The first byte is
   cheap here because the seed input ``AAAA`` already differs from ``C`` by
   two bit flips.

17. Heartbleed: reading a megabyte
----------------------------------

From :doc:`/api/gallery/software/leaks/plot_17_heartbleed`. A real heartbeat
could claim 65535 bytes. How many requests read 1 MiB of heap, and why did
that make revoking certificates necessary?

.. dropdown:: Solution

   .. doctest::

      >>> math.ceil(2**20 / (65535 - 1))
      17
      >>> fixed = sw.heartbleed(b"x", sw.HEARTBLEED_MAX, patched=True)
      >>> fixed.response
      b''

   A 1-byte payload claiming 65535 leaks 65534 bytes, so 17 requests read
   a megabyte, and an attacker could repeat them freely because the
   over-read left no log entry. Each response holds whatever heap memory
   lay after the record, which on a long-running server included session
   cookies, passwords and, as the CloudFlare challenge showed, the server's
   private RSA key. Since nobody could tell whether a key had leaked, every
   affected certificate had to be treated as compromised, revoked and
   reissued, not just the software patched.
