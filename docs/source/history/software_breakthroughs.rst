Software security: breakthroughs
================================

.. include:: /_generated/nav/software.rst

.. epigraph::

   "smash the stack [C programming] n. On many C implementations it is
   possible to corrupt the execution stack by writing past the end of an
   array declared auto in a routine."
   -- Aleph One, *Smashing the Stack for Fun and Profit*, Phrack 49, 1996,
   quoting the Jargon File

A program's memory holds data and the addresses that steer it side by side:
a return address sits a few bytes past a buffer, a function pointer next to a
name, a length field next to the bytes it describes. A program that trusts a
length it did not check lets its input overwrite or read those neighbours.
Software security grew out of that one observation, from Anderson's report of
1972 to Heartbleed in 2014. Attackers moved from injecting code, to reusing
the code already there, to leaking the secrets that defences rely on.
Defenders answered with canaries, non-executable memory, randomized layouts
and control-flow checks, and learned to find the bugs first with fuzzers and
symbolic execution. The same mistake, mixing code and data, reappeared on the
web as SQL injection and cross-site scripting.

This chronology traces the ideas behind :mod:`cybersecuritykit.software`.
Every attack runs on a toy 16-bit virtual machine with a toy libc; its
``SHELL`` instruction only records the command it was given, and nothing
touches the host. The mitigations are switches on
:class:`~cybersecuritykit.software.core.base.Mitigations`, so each example
can show one attack against each defence. Addresses are written in
hexadecimal, words are 16 bits and little-endian, and :math:`\|` joins byte
strings. Symbolic execution, fuzzing and integer overflow on smart contracts
are taught in blockchainkit, in `King's symbolic execution
<https://cpoli.github.io/blockchainkit/history/contracts_breakthroughs.html#king-s-symbolic-execution>`__,
`Oyente
<https://cpoli.github.io/blockchainkit/history/contracts_breakthroughs.html#oyente-symbolic-execution-finds-contract-bugs>`__,
`Echidna
<https://cpoli.github.io/blockchainkit/history/contracts_breakthroughs.html#property-based-fuzzing-of-contracts-echidna>`__
and `the DAO's reentrancy
<https://cpoli.github.io/blockchainkit/history/vm_breakthroughs.html#the-dao-and-reentrancy>`__;
this page applies the same ideas to machine code and only summarizes what is
taught there.

.. contents:: Timeline
   :local:
   :depth: 1

1972 -- Anderson's unchecked-length overflow
--------------------------------------------

In 1972 the US Air Force asked James P. Anderson how to run programs of
different clearances on one computer. His planning study listed the ways a
user program could take over the supervisor, among them a routine that
"does not check the source and destination addresses properly": the
supervisor copies as many bytes as the user asks for into a fixed buffer, and
the bytes past its end land on data the supervisor trusts. For a buffer of
:math:`n` bytes at address :math:`b` and a request of :math:`\ell` bytes,

.. math::

   \ell > n \;\Rightarrow\; \mathrm{mem}[b + n \,..\, b + \ell - 1]
   \text{ is written by the user}.

Anderson's answer was a reference monitor that checks every access, and the
bug he described has stayed the commonest in systems code.

*Implementation:* :func:`cybersecuritykit.software.systems.overflow.anderson_overflow`
runs :func:`~cybersecuritykit.software.systems.overflow.monitor_target`, a toy
monitor that reads a length byte and then that many bytes into an 8-byte
buffer in front of a ``privileged`` flag; nine bytes set the flag, and the
bounds-checked monitor refuses them. The real target was a supervisor call
on a 1970s mainframe, not a single flag.

*References:* J. P. Anderson, *Computer Security Technology Planning Study*,
ESD-TR-73-51, Vol. II, US Air Force Electronic Systems Division (1972).
`PDF <https://seclab.cs.ucdavis.edu/projects/history/papers/ande72.pdf>`__.

.. minigallery:: ../../examples/software/overflows/plot_01_anderson_overflow.py

1976 -- King's symbolic execution
---------------------------------

James C. King proposed running a program on symbols instead of values. Each
input becomes a variable, registers hold expressions over the variables, and
a branch on an expression :math:`e` splits execution into two paths, one
assuming :math:`e = 0` and the other :math:`e \neq 0`. The assumptions along a
path form its path condition; a solution of the condition is a test input
that drives the program down that path,

.. math::

   \mathrm{pc} = \bigwedge_j \bigl(e_j(x) \bowtie_j 0\bigr), \qquad
   \bowtie_j \in \{=, \neq\}.

blockchainkit's `entry
<https://cpoli.github.io/blockchainkit/history/contracts_breakthroughs.html#king-s-symbolic-execution>`__
explains the idea on contract code; here it runs on the toy machine to find
the input that reaches ``ABORT``.

*Implementation:* :func:`cybersecuritykit.software.systems.symbolic.symbolic_execute`
explores every path of a toy program and returns a
:class:`~cybersecuritykit.software.core.base.SymbolicPath` per path with a
solving input. Expressions are linear modulo :math:`2^{16}` and path
conditions are solved by a bounded backtracking search over byte values,
where King's EFFIGY system used a theorem prover over PL/I programs.

*References:* J. C. King, "Symbolic execution and program testing",
*Communications of the ACM* 19(7), 385–394 (1976).
`DOI <https://doi.org/10.1145/360248.360252>`__.

.. minigallery:: ../../examples/software/bug_finding/plot_02_king_symbolic_execution.py

1988 -- The Morris worm's fingerd overflow
------------------------------------------

On 2 November 1988 Robert T. Morris's worm spread across the Internet. One of
its ways into a VAX was ``fingerd``, which read the request line with
``gets`` into a 512-byte buffer on the stack. Eugene Spafford's analysis
showed that the worm sent 536 bytes: machine code that ran ``/bin/sh``,
followed by bytes that overwrote the saved return address with the address of
the buffer. When the function returned, the processor jumped into the
attacker's code:

.. math::

   \text{code} \;\|\; \text{padding} \;\|\; \&\text{buffer}.

It was the first widely seen exploit of a stack overflow.

*Implementation:* :func:`cybersecuritykit.software.systems.overflow.fingerd_attack`
sends toy shellcode, padding and the buffer's address to
:func:`~cybersecuritykit.software.systems.overflow.fingerd_target`, a toy
server with a 32-byte buffer read without a length check. ``SHELL`` records
``/bin/sh`` instead of starting it; the worm's other vectors and its spreading
are not modelled.

*References:* E. H. Spafford, "The Internet Worm Program: An Analysis",
*ACM SIGCOMM Computer Communication Review* 19(1), 17–57 (1989).
`DOI <https://doi.org/10.1145/66093.66095>`__.

.. minigallery:: ../../examples/software/overflows/plot_03_morris_worm_fingerd.py

1990 -- Miller's random fuzzing
-------------------------------

During a storm in 1988 a noisy dial-up line fed Barton Miller's Unix session
random characters, and several utilities crashed. His operating-systems class
built ``fuzz``, which sends random strings to a program and watches for
crashes and hangs; it crashed or hung about a quarter of the Unix utilities
they tried. Random testing needs no model of the program, and finds a bug
that a fraction :math:`p` of inputs trigger with probability

.. math::

   P(\text{crash within } N \text{ inputs}) = 1 - (1 - p)^N.

Long unchecked lines like fingerd's have a large :math:`p`; a crash behind a
magic value has a tiny one.

*Implementation:* :func:`cybersecuritykit.software.systems.fuzzing.random_fuzz`
runs a toy program on seeded random byte strings and returns a
:class:`~cybersecuritykit.software.core.base.FuzzResult` with the crashes and
the edge coverage over time. The targets are toy programs on the toy VM, not
Unix utilities, and a crash is a VM fault.

*References:* B. P. Miller, L. Fredriksen and B. So, "An empirical study of
the reliability of UNIX utilities", *Communications of the ACM* 33(12),
32–44 (1990). `DOI <https://doi.org/10.1145/96267.96279>`__.

.. minigallery:: ../../examples/software/bug_finding/plot_04_miller_random_fuzzing.py

1996 -- Aleph One's stack smashing
----------------------------------

Aleph One's article in Phrack 49 turned the fingerd trick into a recipe
anyone could follow: how the stack frame is laid out, how to write
shellcode with no zero bytes that finds its own ``"/bin/sh"`` string, and how
to cope with not knowing the buffer's exact address. Arguments and
environment variables shift the stack by an unknown :math:`d` bytes, so the
payload starts with a *NOP sled* of :math:`s` no-operation bytes and returns
into it; any landing point in the sled slides into the shellcode. With
:math:`d` uniform on :math:`0, \dots, J`,

.. math::

   P(\text{success}) = \frac{\min(s, J) + 1}{J + 1}.

*Implementation:* :func:`cybersecuritykit.software.systems.overflow.stack_smash`
attacks :func:`~cybersecuritykit.software.systems.overflow.smash_target`, a
64-byte buffer, with a sled, the toy shellcode and a guessed address, and
reports a :class:`~cybersecuritykit.software.core.base.SmashResult`. The toy
shellcode finds its string relative to the stack pointer, as Aleph One's
``jmp``/``call`` trick does; there is no real system call to make.

*References:* Aleph One, "Smashing the Stack for Fun and Profit", *Phrack* 7(49),
file 14 (1996). `Article <http://phrack.org/issues/49/14.html>`__.

.. minigallery:: ../../examples/software/overflows/plot_05_aleph_one_stack_smashing.py

1997 -- Return-into-libc
------------------------

Patches that made the stack non-executable stopped injected shellcode. In
August 1997 Solar Designer showed on Bugtraq that the attacker does not need
to run injected code: the overflow can overwrite the return address with the
address of libc's ``system`` and place, where ``system`` looks for its
argument, the address of a ``"/bin/sh"`` string that libc already contains,

.. math::

   \text{padding} \;\|\; \&\texttt{system} \;\|\; \text{fake return}
   \;\|\; \&\texttt{"/bin/sh"}.

Every byte sent is data, so no execute permission is ever needed. The post
also proposed a fix, mapping libraries at addresses containing a zero byte.

*Implementation:* :func:`cybersecuritykit.software.systems.reuse.return_into_libc`
overflows the fingerd target with the addresses of ``system`` and ``binsh`` in
:func:`~cybersecuritykit.software.systems.vm.toy_libc`; it still works with
W^X on and is stopped by a canary or by CFI's shadow stack. The toy libc has
a handful of routines, not the C library.

*References:* Solar Designer, "Getting around non-executable stack (and
fix)", Bugtraq mailing list, 10 August 1997.
`Archive <https://seclists.org/bugtraq/1997/Aug/63>`__.

.. minigallery:: ../../examples/software/code_reuse/plot_06_return_into_libc.py

1998 -- StackGuard canaries
---------------------------

Crispin Cowan and colleagues changed the compiler instead of the attack. The
function prologue places a *canary* word between the locals and the return
address, and the epilogue checks it before returning. A linear overflow that
reaches the return address must overwrite the canary first, and fails the
check unless it writes the canary's exact value. For a random
:math:`w`-bit canary a blind guess succeeds with probability

.. math::

   P(\text{guess}) = 2^{-w}.

The same idea, as GCC's ``-fstack-protector``, now guards most compiled code.
It protects only the return address: data next to a buffer, function pointers
and format-string writes go around it.

*Implementation:* ``Mitigations(canary=True)`` makes the toy VM's ``CANARY``
instruction push a 16-bit word drawn from the run's seed and ``CHECK`` abort
with "stack smashing detected" when it changed, the behaviour
:class:`~cybersecuritykit.software.core.base.Mitigations` documents. Real
canaries are 32 or 64 bits and often contain a zero byte to stop string
copies.

*References:* C. Cowan, C. Pu, D. Maier, H. Hinton, J. Walpole, P. Bakke,
S. Beattie, A. Grier, P. Wagle and Q. Zhang, "StackGuard: Automatic adaptive
detection and prevention of buffer-overflow attacks", *7th USENIX Security
Symposium*, 63–78 (1998).
`PDF <https://www.usenix.org/legacy/publications/library/proceedings/sec98/full_papers/cowan/cowan.pdf>`__.

.. minigallery:: ../../examples/software/defences/plot_07_stackguard_canaries.py

1998 -- SQL injection
---------------------

In Phrack 54 rain.forest.puppy showed that web applications which paste form
fields into SQL statements let the user write SQL. A login page that builds

.. code-block:: sql

   SELECT name, role FROM users WHERE name = '<name>' AND password = '<password>'

ends the name string when the name contains a quote: ``admin' --`` keeps
only the name test and comments out the password, and ``' OR '1' = '1``
makes the condition a tautology,

.. math::

   (\text{password} = \text{''}) \lor (\text{'1'} = \text{'1'}) \;\equiv\; \top.

The fix keeps code and data apart: the statement is parsed with ``?``
placeholders and the values are bound afterwards, so a bound value can never
change the statement's structure.

*Implementation:* :func:`cybersecuritykit.software.systems.web.login` checks a
password with either a pasted or a parameterized statement, and
:func:`~cybersecuritykit.software.systems.web.sql_injection` sends
``admin' --``; both run on :func:`~cybersecuritykit.software.systems.web.query`,
a toy query language over a three-row table of ``example.test`` accounts, not
a database.

*References:* rain.forest.puppy, "NT Web Technology Vulnerabilities",
*Phrack* 8(54), article 8 (1998).
`Article <http://phrack.org/issues/54/8.html>`__.

.. minigallery:: ../../examples/software/web/plot_08_sql_injection.py

2000 -- Format-string attacks
-----------------------------

In 1999 and 2000 exploits for ``wu-ftpd``, ``rpc.statd`` and others showed
that ``printf(buf)``, with user input as the format, is a memory-corruption
bug. ``printf`` takes its arguments from the stack whether or not they were
passed, so ``%x`` reads the caller's frame, canary and return address
included, and ``%n`` writes the number of characters printed so far through a
pointer argument. With positional arguments the attacker writes through a
pointer planted in the format string itself:

.. math::

   \texttt{\%}N\texttt{\$n}:\quad
   \mathrm{mem}[\mathrm{stack}[N]] \leftarrow \text{characters printed}.

Tim Newsham's 2000 paper and scut's 2001 guide for team teso set the
technique out. A read leaks the canary and the libc address that ASLR hides;
a write changes data directly, past a canary and W^X.

*Implementation:* :func:`cybersecuritykit.software.systems.format_string.format_string_leak`
reads one stack slot of
:func:`~cybersecuritykit.software.systems.format_string.format_string_target`,
and :func:`~cybersecuritykit.software.systems.format_string.format_string_write`
uses ``%n`` to point the program's command at ``admin``; the patched target
prints the input with ``%s``. The toy ``PRINTF`` supports ``%x``, ``%s``,
``%n``, ``%%``, widths and ``%N$`` on 16-bit words.

*References:* T. Newsham, "Format String Attacks", Guardent (September 2000);
scut / team teso, "Exploiting Format String Vulnerabilities" (2001).
`PDF <https://cs155.stanford.edu/papers/formatstring-1.2.pdf>`__.

.. minigallery:: ../../examples/software/leaks/plot_09_format_string_attacks.py

2000 -- Cross-site scripting
----------------------------

On 2 February 2000 CERT advisory CA-2000-02, "Malicious HTML Tags Embedded in
Client Web Requests", described sites that echo text from a request into the
page they return. A link whose search term is a ``<script>`` element makes
the trusted site serve the attacker's script, which runs with the site's
cookies; the advisory noted that the problem "has also been described as
'cross-site' scripting". The fix is to encode output for its context: inside
HTML text every value is escaped so the characters that change structure
become entities,

.. math::

   \texttt{<} \mapsto \texttt{\&lt;},\quad
   \texttt{>} \mapsto \texttt{\&gt;},\quad
   \texttt{\&} \mapsto \texttt{\&amp;},\quad
   \texttt{"} \mapsto \texttt{\&quot;},\quad
   \texttt{'} \mapsto \texttt{\&\#x27;}.

*Implementation:* :func:`cybersecuritykit.software.systems.web.reflected_xss`
renders a search page on ``shop.example.test`` with
:func:`~cybersecuritykit.software.systems.web.render`, with or without
:func:`~cybersecuritykit.software.systems.web.escape_html`, and returns an
:class:`~cybersecuritykit.software.core.base.XSSResult` listing the scripts
the page's author did not write. The toy browser only lists ``<script>``
bodies; it parses no HTML and runs nothing.

*References:* CERT Coordination Center, "Malicious HTML Tags Embedded in
Client Web Requests", Advisory CA-2000-02 (2000), in *CERT Advisories 2000*.
`PDF <https://resources.sei.cmu.edu/asset_files/WhitePaper/2000_019_001_496188.pdf>`__.

.. minigallery:: ../../examples/software/web/plot_10_cross_site_scripting.py

2001 -- PaX address-space layout randomization
----------------------------------------------

Return-into-libc needs the address of ``system``. In 2001 the PaX project's
ASLR started loading libraries, the stack and the heap at random offsets each
time a process starts, so the attacker must guess them. In 2004 Hovav Shacham
and colleagues measured what that buys: 32-bit Linux gave libraries only 16
bits of randomness, and a forking server keeps the same layout in every
child, so the attacker tries the :math:`2^b` offsets in turn and needs on
average

.. math::

   \mathbb{E}[\text{attempts}] = \frac{2^b + 1}{2},

about 216 seconds against Apache in their experiment, against :math:`2^b`
attempts when every attempt meets a fresh layout. 64-bit address spaces made
the entropy large enough to matter, and leaks became the way around it.

*Implementation:* ``Mitigations(aslr_bits=b)`` slides libc and the stack by a
seeded multiple of 16 bytes with :math:`b \le 8`;
:func:`cybersecuritykit.software.systems.aslr.aslr_brute_force` repeats a
return-into-libc guess with or without re-randomization and
:func:`~cybersecuritykit.software.systems.aslr.expected_attempts` gives the
mean. The toy randomizes two regions, not every mapping.

*References:* PaX Team, "Address Space Layout Randomization" (2001),
`text <https://pax.grsecurity.net/docs/aslr.txt>`__; H. Shacham, M. Page,
B. Pfaff, E.-J. Goh, N. Modadugu and D. Boneh, "On the effectiveness of
address-space randomization", *ACM CCS*, 298–307 (2004).
`DOI <https://doi.org/10.1145/1030083.1030124>`__.

.. minigallery:: ../../examples/software/defences/plot_11_pax_aslr.py

2003 -- W^X: write or execute, never both
-----------------------------------------

The fingerd and Aleph One attacks run code from the stack, which works only
because the stack is executable. OpenBSD 3.3, released in May 2003, made W^X
the default policy: a page may be writable or executable, never both, so
injected bytes can be written but not run. PaX's PAGEEXEC had done the same
on Linux in 2000, and the NX bit that AMD and Intel added to x86 in 2003-2004
made the check cheap on every page. As a rule on permissions,

.. math::

   \forall\,\text{page}:\; \neg(\mathrm{W} \wedge \mathrm{X}).

It ended code injection on the stack, and pushed attackers to reuse code
already mapped executable: return-into-libc and, later, ROP.

*Implementation:* ``Mitigations(wx=True)`` maps text and libc ``r-x`` and data
and the stack ``rw-``, as :func:`cybersecuritykit.software.systems.vm.memory_map`
shows; the VM faults when it fetches from a non-executable region. The toy
has four regions and no ``mprotect`` or JIT.

*References:* OpenBSD Project, "OpenBSD 3.3 release" (2003).
`Release notes <https://www.openbsd.org/33.html>`__.

.. minigallery:: ../../examples/software/defences/plot_12_wx_non_executable_memory.py

2005 -- Control-flow integrity
------------------------------

Canaries, W^X and ASLR each block one route without saying what the program
is allowed to do. Martín Abadi, Mihai Budiu, Úlfar Erlingsson and Jay Ligatti
did: compute the program's control-flow graph ahead of time and check every
indirect transfer against it at run time. A jump from :math:`s` to :math:`t`
is allowed only if

.. math::

   (s, t) \in E_{\mathrm{CFG}}.

They inserted label checks before each indirect call and return, and paired
them with a protected shadow stack for returns. Deployed CFI, such as
Clang's and Microsoft's Control Flow Guard, keeps the idea with coarser
graphs, which leaves calls to any valid function start open.

*Implementation:* ``Mitigations(cfi=True)`` checks returns against a shadow
stack and indirect calls against ``ENTRY`` labels, so
:func:`cybersecuritykit.software.systems.reuse.function_pointer_attack`
into the middle of a function is stopped and one into ``system`` itself is
not. The toy's graph has one class of call targets, not a graph per call
site.

*References:* M. Abadi, M. Budiu, Ú. Erlingsson and J. Ligatti,
"Control-flow integrity", *ACM CCS*, 340–353 (2005).
`DOI <https://doi.org/10.1145/1102120.1102165>`__.

.. minigallery:: ../../examples/software/defences/plot_13_control_flow_integrity.py

2005 -- DART's concolic testing
-------------------------------

Symbolic execution had stalled on what solvers could not handle and on the
number of paths. Patrice Godefroid, Nils Klarlund and Koushik Sen combined
it with concrete runs. DART runs the program on a random input, records the
path condition of that run, negates its last branch not yet tried, solves for
a new input and runs again; concrete values stand in for whatever the solver
cannot model. Each run covers a new path:

.. math::

   \mathrm{pc}' = c_1 \wedge \dots \wedge c_{j-1} \wedge \neg c_j.

The paper's first example aborts only when :math:`x \neq y` and
:math:`2x = x + 10`, which random testing almost never hits and DART finds
within a few runs. SAGE, KLEE and the contract tools blockchainkit covers grew
from this loop.

*Implementation:* :func:`cybersecuritykit.software.systems.symbolic.concolic_test`
runs that loop on a toy program and returns a
:class:`~cybersecuritykit.software.core.base.ConcolicResult`;
:func:`~cybersecuritykit.software.systems.symbolic.dart_target` is the paper's
example in toy machine code over byte inputs. The solver is the same bounded
search as the symbolic executor's, not a constraint solver.

*References:* P. Godefroid, N. Klarlund and K. Sen, "DART: Directed automated
random testing", *ACM PLDI*, 213–223 (2005).
`DOI <https://doi.org/10.1145/1065010.1065036>`__.

.. minigallery:: ../../examples/software/bug_finding/plot_14_dart_concolic_testing.py

2007 -- Return-oriented programming
-----------------------------------

Return-into-libc calls whole functions, and defenders could remove the
dangerous ones. Hovav Shacham's "The Geometry of Innocent Flesh on the Bone"
showed that libc is full of short instruction sequences ending in ``ret``,
some never intended by the compiler because they start in the middle of
another instruction. Each *gadget* does a little work and returns to the next
address on the stack, so a stack of gadget addresses and constants is a
program,

.. math::

   \mathit{sp} \to g_1, \; v_1, \; v_2, \; g_2, \; g_3, \; \dots,

and a large enough library holds a Turing-complete set of gadgets. ROP beats
W^X with no injected code and no calls to whole functions, which is why CFI
became the answer.

*Implementation:* :func:`cybersecuritykit.software.systems.reuse.find_gadgets`
scans the toy libc for sequences ending in ``RET``, including ones that start
inside other instructions, and
:func:`~cybersecuritykit.software.systems.reuse.rop_attack` runs a chain from
:func:`~cybersecuritykit.software.systems.reuse.rop_chain` that adds two
constants into the address of ``"/bin/sh"`` and returns onto ``system``'s
``SHELL``. The toy libc holds five gadgets; the Turing-complete set is not built.

*References:* H. Shacham, "The geometry of innocent flesh on the bone:
return-into-libc without function calls (on the x86)", *ACM CCS*, 552–561
(2007). `DOI <https://doi.org/10.1145/1315245.1315313>`__.

.. minigallery:: ../../examples/software/code_reuse/plot_15_return_oriented_programming.py

2013 -- AFL's coverage-guided fuzzing
-------------------------------------

Michał Zalewski's american fuzzy lop made fuzzing find deep bugs without a
model or a solver. It instruments the program to record which control-flow
edges each input takes; an input that reaches a new edge joins the corpus,
and mutations of corpus entries (bit flips, arithmetic, block insertion and
deletion) drive the search. A magic value that random fuzzing must guess
whole is learned one byte at a time, because each correct byte reaches a new
edge:

.. math::

   \mathbb{E}[\text{executions}] \approx k \cdot 256 \cdot m
   \quad\text{instead of}\quad 256^k,

for :math:`k` magic bytes and :math:`m` mutations per useful byte guess. AFL
and its descendants, libFuzzer and OSS-Fuzz, have found thousands of bugs in
widely used software.

*Implementation:* :func:`cybersecuritykit.software.systems.fuzzing.coverage_fuzz`
keeps a corpus of inputs that reached new edges of the toy VM and mutates
them; on :func:`~cybersecuritykit.software.systems.fuzzing.magic_target` its
corpus spells out the magic bytes in order. The toy has no fork server,
deterministic stages or edge-hit buckets.

*References:* M. Zalewski, "american fuzzy lop" (2013), and its technical
whitepaper. `Technical details <https://lcamtuf.coredump.cx/afl/technical_details.txt>`__.

.. minigallery:: ../../examples/software/bug_finding/plot_16_afl_coverage_fuzzing.py

2014 -- Heartbleed
------------------

TLS heartbeats (RFC 6520) let a peer send a payload with a 16-bit length and
get the same bytes back. OpenSSL 1.0.1 copied as many bytes as the length
field claimed, whatever the record actually held, so a 1-byte payload
claiming 65535 bytes returned up to 64 KiB of the server's memory: session
cookies, passwords and private keys. Each request leaks

.. math::

   \text{leaked} = \text{claimed} - \lvert\text{payload}\rvert

bytes, and the over-read left no trace in logs. The fix, released on
7 April 2014, drops any heartbeat whose claimed length exceeds the record.
Durumeric and colleagues found that about a quarter to a half of HTTPS
servers had been vulnerable and measured how slowly they were patched and
their certificates replaced.

*Implementation:* :func:`cybersecuritykit.software.systems.heartbleed.heartbleed`
sends a heartbeat to
:func:`~cybersecuritykit.software.systems.heartbleed.heartbleed_target`, a toy
server whose 16-byte record buffer sits in front of a 32-byte secret, and
returns a :class:`~cybersecuritykit.software.core.base.HeartbleedResult`; the
patched server returns nothing. There is no TLS, only the length check.

*References:* CVE-2014-0160 (2014),
`record <https://www.cve.org/CVERecord?id=CVE-2014-0160>`__; Z. Durumeric,
F. Li, J. Kasten, J. Amann, J. Beekman, M. Payer, N. Weaver, D. Adrian,
V. Paxson, M. Bailey and J. A. Halderman, "The matter of Heartbleed",
*ACM IMC*, 475–488 (2014). `DOI <https://doi.org/10.1145/2663716.2663755>`__.

.. minigallery:: ../../examples/software/leaks/plot_17_heartbleed.py
