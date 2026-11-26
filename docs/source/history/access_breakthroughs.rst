Access control: breakthroughs
=============================

.. include:: /_generated/nav/access.rst

.. epigraph::

   "Every program and every user of the system should operate using the
   least set of privileges necessary to complete the job."
   -- Jerome Saltzer and Michael Schroeder, *The Protection of Information
   in Computer Systems*, 1975

Access control decides who may do what to which object. Time-sharing made it
a problem: once several users shared one machine, the system had to keep
their programs and files apart and still let them share on purpose. The
answers came in waves. The 1960s and 1970s gave the mechanisms
(capabilities, the access matrix, the reference monitor) and the military
lattice models of secrecy and integrity. Theory then asked what can be
decided about a protection system at all, and found that the general
question is undecidable while restricted models are decidable in linear
time. Commercial policies followed, built on transactions, separation of duty
and conflicts of interest, and the field ended up with roles, credentials,
attributes and relationship graphs that serve millions of users.

This chronology traces the ideas behind :mod:`cybersecuritykit.access`, from
Dennis and Van Horn's capabilities of 1966 to Google's Zanzibar of 2019. A
protection state is an access matrix :math:`A` with a row per subject
:math:`s` and a column per object :math:`o`, and :math:`A[s, o]` is the set of
rights :math:`s` holds over :math:`o`. Each entry states the problem, gives
the mechanism and its key equation, and links the code and a gallery example
that reproduce it. Every system is a toy: subjects and objects are a handful
of names, searches are bounded, and nothing touches a real operating
system's permissions. Capability-based security reappears in smart
contracts, where blockchainkit tells `that part of the story
<https://cpoli.github.io/blockchainkit/history/contracts_breakthroughs.html#miller-s-e-language-and-capability-based-security>`__,
and the signatures behind credentials are taught in blockchainkit's
`public-key history
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#rsa-and-the-public-trapdoor>`__.

.. contents:: Timeline
   :local:
   :depth: 1

1966 -- Dennis and Van Horn's capabilities
------------------------------------------

Multiprogrammed computers ran several computations in one memory, and each
needed a boundary that its own bugs could not cross. Jack Dennis and Earl
Van Horn, at MIT, gave each computation a *sphere of protection*: a list of
capabilities, the C-list. A capability is a pair of an object and the rights
it conveys, and a process names objects only by an index into its own list,
so it cannot even refer to what it was never given. A capability may be
handed on with fewer rights, never more:

.. math::

   \operatorname{attenuate}((o, R), R') = (o, R \cap R'),
   \qquad
   \operatorname{invoke}(L, i, r) \iff i < |L| \text{ and } r \in R_{L_i}.

*Implementation:* :func:`cybersecuritykit.access.systems.capabilities.capability`,
:func:`~cybersecuritykit.access.systems.capabilities.capability_attenuate` and
:func:`~cybersecuritykit.access.systems.capabilities.capability_invoke` model the
C-list as a tuple, and
:func:`~cybersecuritykit.access.systems.capabilities.matrix_to_capabilities`
reads one off an access matrix. The capabilities are plain values: nothing
stops Python code from forging one, where the real design kept C-lists in
supervisor memory.

*References:* J. B. Dennis and E. C. Van Horn, "Programming semantics for
multiprogrammed computations", *Communications of the ACM* 9(3), 143–155
(1966), `DOI <https://doi.org/10.1145/365230.365252>`__.

.. minigallery:: ../../examples/access/discretionary/plot_01_dennis_van_horn_capabilities.py

1971 -- Lampson's access matrix
-------------------------------

Capabilities, access control lists and file permissions looked like
different mechanisms. Butler Lampson showed they were views of one object.
The protection state is a matrix with a row per domain (subject) and a column
per object. Reading a column gives the object's access control list, reading
a row gives the subject's capability list. Lampson also gave rules for
changing the matrix: the owner of an object may add or remove any right in
its column, and a holder of the *copy flag* :math:`r^*` may pass :math:`r`
on:

.. math::

   \operatorname{ACL}(o) = \{(s, A[s, o])\}_s,
   \qquad
   r^* \in A[s, o] \implies s \text{ may enter } r \text{ in } A[s', o].

*Implementation:* :func:`cybersecuritykit.access.systems.matrix.access_matrix`
builds an immutable matrix, :func:`~cybersecuritykit.access.systems.matrix.acl`
and :func:`~cybersecuritykit.access.systems.matrix.capability_list` read its
columns and rows, and :func:`~cybersecuritykit.access.systems.matrix.matrix_grant`
and :func:`~cybersecuritykit.access.systems.matrix.matrix_revoke` apply the
owner and copy-flag rules. Each change returns a new matrix, and the matrix
does not record who granted what, so revocation does not cascade, as in
Lampson's paper.

*References:* B. W. Lampson, "Protection", *Proceedings of the 5th Princeton
Conference on Information Sciences and Systems*, 437–443 (1971); reprinted in
*ACM SIGOPS Operating Systems Review* 8(1), 18–24 (1974),
`DOI <https://doi.org/10.1145/775265.775268>`__.

.. minigallery:: ../../examples/access/discretionary/plot_02_lampson_access_matrix.py

1972 -- Anderson's reference monitor
------------------------------------

The US Air Force wanted computers that could hold classified data for users
with different clearances, and penetration teams kept breaking every system
they tried. James Anderson's planning study named what was missing: one
*reference validation mechanism* through which every reference of a subject
to an object must pass. It must be tamper-proof, always invoked (complete
mediation) and small enough to be analyzed and tested. Complete mediation is
the property that makes the policy mean anything: if some path is not
checked, what the matrix says is only advice. Over a trace of requests,

.. math::

   \text{bypassed} = |\{q : q \text{ unmediated}\}|,
   \qquad
   \text{violations} = |\{q : q \text{ unmediated},\ \operatorname{right}(q) \notin A[s_q, o_q]\}|.

*Implementation:* :func:`cybersecuritykit.access.systems.monitor.reference_monitor`
checks each :class:`~cybersecuritykit.access.core.base.AccessRequest` against
a matrix, logs the decision, and lets requests on an unmediated path (such
as ``"dma"``) through without a check or a log entry. Only complete mediation
is modeled; tamper-proofing and verifiability are properties of a real
kernel's construction.

*References:* J. P. Anderson, *Computer Security Technology Planning Study*,
ESD-TR-73-51, Vol. I, Electronic Systems Division, USAF (October 1972).

.. minigallery:: ../../examples/access/kernels/plot_03_anderson_reference_monitor.py

1973 -- Bell and LaPadula's lattice of secrecy
----------------------------------------------

A matrix says who may read a file, but not where the data goes afterwards:
a program with read access to a secret file and write access to a public
one can copy the first into the second. David Bell and Leonard LaPadula, at
MITRE, attached levels to everything. A level is a rank and a set of
categories, and levels form a lattice under dominance. A subject may read
only objects its level dominates (the *simple security property*) and may
append only to objects whose level dominates its own (the *\*-property*);
a read-write access needs both, so equal levels. Information flows only
upwards, whatever a Trojan horse does:

.. math::

   (r_a, C_a) \succeq (r_b, C_b) \iff r_a \ge r_b \text{ and } C_a \supseteq C_b,
   \qquad
   \text{read}: L_s \succeq L_o,
   \quad
   \text{append}: L_o \succeq L_s,
   \quad
   \text{write}: L_s = L_o.

*Implementation:* :func:`cybersecuritykit.access.systems.blp.security_level`,
:func:`~cybersecuritykit.access.systems.blp.dominates`,
:func:`~cybersecuritykit.access.systems.blp.level_join`,
:func:`~cybersecuritykit.access.systems.blp.level_meet` and
:func:`~cybersecuritykit.access.systems.blp.security_lattice` build the
lattice, and :func:`~cybersecuritykit.access.systems.blp.blp_allows` applies
the two properties to Bell and LaPadula's four modes, read, append, write
and execute. The model's trusted subjects, current levels and
discretionary matrix are left out.

*References:* D. E. Bell and L. J. LaPadula, *Secure Computer Systems:
Mathematical Foundations*, MITRE Technical Report MTR-2547, Vol. I (1973).

.. minigallery:: ../../examples/access/lattices/plot_04_bell_lapadula.py

1975 -- Saltzer and Schroeder's design principles
-------------------------------------------------

By the mid-1970s Multics and its successors had shown how much protection
could be built in, and the lesson was that mechanisms mattered less than how
they were used. Jerome Saltzer and Michael Schroeder distilled eight design
principles, among them economy of mechanism, complete mediation, open design
and psychological acceptability. Two can be measured on a protection state.
*Least privilege*: every program should hold only the rights its job needs.
*Fail-safe defaults*: whatever is not granted is denied. Given the rights a
matrix grants and the requests a workload makes,

.. math::

   \text{excess} = \{(s, o, r) : r \in A[s, o]\} \setminus
   \{(s_q, o_q, r_q) : q \in W\}.

*Implementation:*
:func:`cybersecuritykit.access.systems.least_privilege.least_privilege_audit`
reports the granted, used and excess rights and the refused requests, and
:func:`~cybersecuritykit.access.systems.least_privilege.least_privilege_matrix`
builds the smallest matrix a workload needs. A finite workload stands in for
"the job"; a real audit has to guess the rare requests that a trace misses.

*References:* J. H. Saltzer and M. D. Schroeder, "The protection of
information in computer systems", *Proceedings of the IEEE* 63(9),
1278–1308 (1975), `DOI <https://doi.org/10.1109/PROC.1975.9939>`__.

.. minigallery:: ../../examples/access/kernels/plot_05_saltzer_schroeder_least_privilege.py

1976 -- Harrison, Ruzzo and Ullman's undecidable safety
-------------------------------------------------------

Given a protection system, can a right ever leak to someone who should not
have it? Michael Harrison, Walter Ruzzo and Jeffrey Ullman made the question
precise. A system is a matrix plus commands, each a conjunction of
conditions on the matrix followed by primitive operations: enter, delete,
create and destroy. It is *safe* for :math:`r` if no sequence of commands
enters :math:`r` into a cell that lacked it. They encoded any Turing machine
as a protection system, tape cells as subjects and the head's state as a
right, so that the halting state leaks exactly when the machine halts:

.. math::

   \text{safe}(\Sigma, r) \text{ is undecidable};
   \qquad
   \text{mono-operational commands} \implies \text{decidable}.

*Implementation:* :func:`cybersecuritykit.access.systems.hru.hru_command`,
:func:`~cybersecuritykit.access.systems.hru.hru_system` and
:func:`~cybersecuritykit.access.systems.hru.hru_apply` define and run commands,
:func:`~cybersecuritykit.access.systems.hru.turing_machine_hru` builds the
reduction, and :func:`~cybersecuritykit.access.systems.hru.hru_safety`
searches for a leak. The search is breadth-first and bounded by depth,
creations and states, so a negative answer is a proof only within the
bound.

*References:* M. A. Harrison, W. L. Ruzzo and J. D. Ullman, "Protection in
operating systems", *Communications of the ACM* 19(8), 461–471 (1976),
`DOI <https://doi.org/10.1145/360303.360333>`__.

.. minigallery:: ../../examples/access/safety/plot_06_harrison_ruzzo_ullman_safety.py

1976 -- The take-grant model
----------------------------

If general safety is undecidable, which protection systems can be analyzed?
Anita Jones, Richard Lipton and Lawrence Snyder kept only four rules,
rewriting a directed graph of subjects and objects. A subject with a *take*
edge to :math:`y` copies any edge out of :math:`y`; a subject with a *grant*
edge to :math:`y` gives :math:`y` any of its own edges; a subject may
*create* a vertex and *remove* edges. Safety becomes a graph property,
decided in linear time. In a graph of subjects,

.. math::

   \operatorname{can\_share}(\alpha, x, y) \iff
   \exists s : \alpha \in E(s, y) \text{ and } s, x \text{ lie in one island},

where an island is a component connected by take or grant edges in either
direction.

*Implementation:* :func:`cybersecuritykit.access.systems.take_grant.take_grant_graph`
builds the graph, :func:`~cybersecuritykit.access.systems.take_grant.take_grant_islands`
and :func:`~cybersecuritykit.access.systems.take_grant.take_grant_can_share`
apply the theorem, and
:func:`~cybersecuritykit.access.systems.take_grant.take_grant_share` searches
for a derivation with the rules themselves. The theorem is implemented for
subjects only; graphs with object vertices, which need bridges and spans,
are decided by the bounded search.

*References:* A. K. Jones, R. J. Lipton and L. Snyder, "A linear time
algorithm for deciding security", *17th Annual Symposium on Foundations of
Computer Science*, 33–41 (1976), `DOI <https://doi.org/10.1109/SFCS.1976.1>`__.

.. minigallery:: ../../examples/access/safety/plot_07_take_grant_model.py

1977 -- Biba's integrity model
------------------------------

Bell-LaPadula keeps secrets in, but says nothing about a low-grade program
overwriting a high-grade one. Kenneth Biba, also at MITRE, turned the lattice
upside down for integrity: a subject must not read data less trustworthy
than itself, nor write data more trustworthy. Strict integrity is the exact
dual of Bell-LaPadula. The low-water-mark policy is gentler: the subject may
read anything, but its level drops to the meet of its level and what it
read, so a process that has read a download can no longer write system
files:

.. math::

   \text{read}: I_o \succeq I_s,
   \quad
   \text{write}: I_s \succeq I_o,
   \qquad
   I_s' = I_s \wedge I_o \text{ after a read}.

*Implementation:* :func:`cybersecuritykit.access.systems.biba.biba_allows`
applies strict integrity and
:func:`~cybersecuritykit.access.systems.biba.biba_low_water_mark` replays a
trace under the low-water-mark policy, reusing the levels of
:mod:`cybersecuritykit.access.systems.blp`. Biba's ring policy and his
treatment of invocation are left out.

*References:* K. J. Biba, *Integrity Considerations for Secure Computer
Systems*, MITRE Technical Report MTR-3153, ESD-TR-76-372 (April 1977).

.. minigallery:: ../../examples/access/lattices/plot_08_biba_integrity.py

1982 -- Goguen and Meseguer's noninterference
---------------------------------------------

Bell-LaPadula constrains reads and writes, but information also leaks
through anything a program can observe: whether a file exists, how long a
command takes, whether a name is taken. Joseph Goguen and José Meseguer
stated the goal itself instead of rules for reaching it. Users :math:`G` do
not interfere with an observer :math:`u` if deleting all their commands
from any input sequence leaves what :math:`u` sees unchanged:

.. math::

   \operatorname{obs}_u(\operatorname{run}(w)) =
   \operatorname{obs}_u(\operatorname{run}(\operatorname{purge}_G(w)))
   \quad\text{for every } w.

A system can satisfy every Bell-LaPadula rule and still fail this test.

*Implementation:* :func:`cybersecuritykit.access.systems.noninterference.state_machine`
defines a deterministic machine,
:func:`~cybersecuritykit.access.systems.noninterference.shared_file_machine`
builds a shared file system with a leaking and a partitioned variant, and
:func:`~cybersecuritykit.access.systems.noninterference.noninterference`
checks every sequence up to a given length. The check proves the property
only up to that length; unwinding theorems give proofs for all lengths.

*References:* J. A. Goguen and J. Meseguer, "Security policies and security
models", *1982 IEEE Symposium on Security and Privacy*, 11–20 (1982),
`DOI <https://doi.org/10.1109/SP.1982.10014>`__.

.. minigallery:: ../../examples/access/lattices/plot_09_goguen_meseguer_noninterference.py

1985 -- The Orange Book
-----------------------

A buyer of computers for classified work needed a way to compare products'
security claims. The Department of Defense's Trusted Computer System
Evaluation Criteria, bound in orange, first issued in 1983 and made a
DoD standard in 1985, turned the reference monitor and
Bell-LaPadula into seven classes: D, C1, C2, B1, B2, B3 and A1. Each class
adds requirements to the one below, from discretionary access control and
audit (C) through labels and mandatory access control (B) to a formally
verified design (A1). Because the classes are cumulative, a system's rating
is the highest class whose requirements and all those below are met:

.. math::

   \operatorname{rating}(F) = \max\{c : F \supseteq R_{c'} \text{ for every } c' \le c\}.

*Implementation:* :func:`cybersecuritykit.access.systems.tcsec.tcsec_rating`
rates a set of feature names against
:data:`~cybersecuritykit.access.systems.tcsec.TCSEC_REQUIREMENTS` and reports
what the next class needs. One short feature name stands for each added
requirement; a real evaluation also judged documentation, testing and
assurance evidence against each class.

*References:* U.S. Department of Defense, *Trusted Computer System
Evaluation Criteria*, CSC-STD-001-83 (August 1983); reissued as DoD
5200.28-STD (December 1985).

.. minigallery:: ../../examples/access/kernels/plot_10_orange_book_tcsec.py

1987 -- Clark and Wilson's commercial integrity
-----------------------------------------------

Banks did not care who could read the ledger as much as whether the ledger
stayed correct. David Clark and David Wilson argued that commercial
integrity rests on two old accounting ideas. *Well-formed transactions*:
constrained data items change only through transformation procedures
certified to take valid states to valid states, and every run is logged.
*Separation of duty*: no single user can carry out a fraud alone. Users are
bound to procedures and data by triples, and an integrity verification
procedure checks the state:

.. math::

   (u, t, D) \in \text{Triples} \implies u \text{ may run } t \text{ on } D,
   \qquad
   \operatorname{IVP}(\sigma) \land \operatorname{certified}(t)
   \implies \operatorname{IVP}(t(\sigma)).

*Implementation:* :func:`cybersecuritykit.access.systems.clark_wilson.clark_wilson_policy`
defines procedures and triples,
:func:`~cybersecuritykit.access.systems.clark_wilson.clark_wilson_check`
enforces them,
:func:`~cybersecuritykit.access.systems.clark_wilson.clark_wilson_run` runs and
logs a sequence of requests, and
:func:`~cybersecuritykit.access.systems.clark_wilson.separation_of_duty_violations`
finds users who hold every step of a task. The data items are ledger
balances and the IVP checks only that money is conserved and no balance is
negative.

*References:* D. D. Clark and D. R. Wilson, "A comparison of commercial and
military computer security policies", *1987 IEEE Symposium on Security and
Privacy*, 184–194 (1987), `DOI <https://doi.org/10.1109/SP.1987.10001>`__.

.. minigallery:: ../../examples/access/commercial/plot_11_clark_wilson.py

1988 -- Hardy's confused deputy
-------------------------------

At Tymshare, a compiler held a licence to write files in its own directory
so it could keep usage statistics. A user asked it to write debugging output
to ``SYSX/BILL``, the billing file, and it did. Norm Hardy saw that no access
control list could have prevented this: the compiler used one bag of
authority for two masters and could not say on whose behalf a write was
made. With capabilities, the user passes the authority to name the output
along with the request, so the compiler can only write where the user
could:

.. math::

   \text{ACL}: \text{write}(f) \iff \text{write} \in A[\text{deputy}, f],
   \qquad
   \text{capability}: \text{write}(f) \iff \text{write} \in A[\text{caller}, f].

The same bug recurs wherever a program acts on behalf of others; blockchainkit
follows it into `smart contracts and the E language
<https://cpoli.github.io/blockchainkit/history/contracts_breakthroughs.html#miller-s-e-language-and-capability-based-security>`__.

*Implementation:* :func:`cybersecuritykit.access.systems.deputy.hardy_matrix`
rebuilds the Tymshare matrix and
:func:`~cybersecuritykit.access.systems.deputy.confused_deputy` runs the
compiler request in ``"acl"`` or ``"capability"`` mode and reports whose
authority was used. In capability mode the caller's own write right over
the target stands in for the capability it would pass; there is no full
capability system underneath.

*References:* N. Hardy, "The confused deputy (or why capabilities might have
been invented)", *ACM SIGOPS Operating Systems Review* 22(4), 36–38 (1988),
`DOI <https://doi.org/10.1145/54289.871709>`__.

.. minigallery:: ../../examples/access/discretionary/plot_12_hardy_confused_deputy.py

1989 -- Brewer and Nash's Chinese wall
--------------------------------------

A consultancy may advise two banks, but no consultant may see both banks'
plans. David Brewer and Michael Nash formalized this British financial rule.
Objects belong to company datasets, and datasets to conflict-of-interest
classes. A subject may read an object if it has already accessed that
company, or no company in the same class. Writing is allowed only if the
subject has read no other company's unsanitized data, which it could copy
across the wall. Unlike Bell-LaPadula, the permissions depend on history:

.. math::

   \text{read}(s, o) \iff \forall o' \in H_s :
   \operatorname{company}(o') = \operatorname{company}(o)
   \lor \operatorname{class}(o') \ne \operatorname{class}(o).

*Implementation:* :func:`cybersecuritykit.access.systems.chinese_wall.chinese_wall`
replays a sequence of requests, applying the read and write rules to each
subject's history, and returns the decisions and the companies each subject
has accessed. Sanitized objects belong to no company and are always
readable, and writes to them are refused.

*References:* D. F. C. Brewer and M. J. Nash, "The Chinese wall security
policy", *1989 IEEE Symposium on Security and Privacy*, 206–214 (1989),
`DOI <https://doi.org/10.1109/SECPRI.1989.36295>`__.

.. minigallery:: ../../examples/access/commercial/plot_13_brewer_nash_chinese_wall.py

1992 -- Ferraiolo and Kuhn's role-based access control
------------------------------------------------------

In a hospital or a bank, rights follow job functions, not individuals, and
people change jobs far more often than jobs change. David Ferraiolo and
Richard Kuhn, at NIST, attached permissions to roles and assigned users to
roles. An organization then administers user and permission assignments
instead of a full matrix, and a role hierarchy lets a senior role inherit
its juniors' permissions. Sandhu and colleagues' RBAC96 family added
sessions and constraints such as separation of duty:

.. math::

   \operatorname{perms}(u) = \bigcup_{(u, r) \in UA}\ \bigcup_{r \succeq r'}
   \{p : (r', p) \in PA\},
   \qquad
   |UA| + |PA| \ll |U|\,|P|.

*Implementation:* :func:`cybersecuritykit.access.systems.rbac.rbac_policy`
builds a policy with a hierarchy,
:func:`~cybersecuritykit.access.systems.rbac.rbac_roles`,
:func:`~cybersecuritykit.access.systems.rbac.rbac_permissions` and
:func:`~cybersecuritykit.access.systems.rbac.rbac_check` evaluate it, and
:func:`~cybersecuritykit.access.systems.rbac.rbac_to_matrix` and
:func:`~cybersecuritykit.access.systems.rbac.rbac_size` compare it with the
equivalent matrix. Sessions and dynamic separation of duty are left out:
every assigned role is always active.

*References:* D. F. Ferraiolo and D. R. Kuhn, "Role-based access controls",
*15th National Computer Security Conference*, 554–563 (1992); R. S. Sandhu,
E. J. Coyne, H. L. Feinstein and C. E. Youman, "Role-based access control
models", *IEEE Computer* 29(2), 38–47 (1996),
`DOI <https://doi.org/10.1109/2.485845>`__.

.. minigallery:: ../../examples/access/policies/plot_14_ferraiolo_kuhn_rbac.py

1996 -- Blaze, Feigenbaum and Lacy's trust management
-----------------------------------------------------

Public-key certificates bound keys to names, and then an access control list
mapped names to rights. On an open network the middle step is the weak one:
the verifier does not know the names and does not care. Matt Blaze, Joan
Feigenbaum and Jack Lacy asked the question directly: does this set of keys
have authority for this action? Local policy and signed credentials are
written in one language, as assertions that an authorizer trusts some
licensees for actions meeting some conditions, and a *compliance checker*
decides whether the policy, through a chain of credentials, supports the
request. With a threshold :math:`k`,

.. math::

   \operatorname{supports}(a, K, x) \iff
   a \in K \lor \exists (a \to L, k, c) :
   c(x) \land |\{l \in L : \operatorname{supports}(l, K, x)\}| \ge k.

*Implementation:* :func:`cybersecuritykit.access.systems.trust_management.assertion`
writes assertions, with
:data:`~cybersecuritykit.access.systems.trust_management.POLICY` as the
root authorizer, and
:func:`~cybersecuritykit.access.systems.trust_management.compliance_check`
decides compliance. Conditions are sets of allowed attribute values rather
than PolicyMaker's general programs, and signatures are assumed verified;
the signing itself is taught in blockchainkit's `public-key history
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#rsa-and-the-public-trapdoor>`__.

*References:* M. Blaze, J. Feigenbaum and J. Lacy, "Decentralized trust
management", *1996 IEEE Symposium on Security and Privacy*, 164–173 (1996),
`DOI <https://doi.org/10.1109/SECPRI.1996.502679>`__.

.. minigallery:: ../../examples/access/policies/plot_15_blaze_policymaker_trust_management.py

2003 -- XACML and attribute-based access control
------------------------------------------------

Roles are too coarse for rules such as "doctors may read the records of
their own ward during working hours": encoding the ward and the hour in
roles multiplies them without end. Attribute-based access control decides
from attributes of the subject, the resource, the action and the
environment. OASIS's XACML standard gave the model a language: rules with a
target of attribute tests and an effect, Permit or Deny, and a *combining
algorithm* that resolves conflicting rules. Under deny-overrides,

.. math::

   d(q) =
   \begin{cases}
   \text{Deny} & \exists \rho : \operatorname{match}(\rho, q) \land e_\rho = \text{Deny}, \\
   \text{Permit} & \text{otherwise, if } \exists \rho : \operatorname{match}(\rho, q), \\
   \text{NotApplicable} & \text{otherwise.}
   \end{cases}

NIST's 2014 guide made the model the reference for federal systems.

*Implementation:* :func:`cybersecuritykit.access.systems.abac.abac_condition`,
:func:`~cybersecuritykit.access.systems.abac.abac_rule` and
:func:`~cybersecuritykit.access.systems.abac.abac_policy` build a policy with
the deny-overrides, permit-overrides or first-applicable algorithm, and
:func:`~cybersecuritykit.access.systems.abac.abac_decide` evaluates a request.
Policy sets, obligations and the Indeterminate result are flattened away: a
missing or mistyped attribute simply fails to match.

*References:* OASIS, *eXtensible Access Control Markup Language (XACML)
Version 1.0*, OASIS Standard (18 February 2003); V. C. Hu et al., *Guide to
Attribute Based Access Control (ABAC) Definition and Considerations*, NIST
SP 800-162 (2014), `DOI <https://doi.org/10.6028/NIST.SP.800-162>`__.

.. minigallery:: ../../examples/access/policies/plot_16_xacml_abac.py

2019 -- Zanzibar and relationship-based access control
------------------------------------------------------

Shared documents, folders and groups make access a property of
relationships: you may view a document because you belong to a group that
may view its folder. Google's Zanzibar, described by Ruoming Pang and
colleagues, stores access as relation tuples ``object#relation@user``, where
the user may itself be a userset such as ``group:eng#member``. Each
namespace rewrites a relation as a union of usersets, so that every editor
is a viewer and viewers of a folder view its documents, and a check is a
search over the tuple graph:

.. math::

   \operatorname{check}(o, r, u) \iff
   \bigvee_{\rho \in \operatorname{rewrite}(r)}
   u \in \rho(o),
   \qquad
   \rho \in \{\text{this},\ \text{computed\_userset},\ \text{tuple\_to\_userset}\}.

*Implementation:* :func:`cybersecuritykit.access.systems.zanzibar.relation_tuple`
parses tuples and :func:`~cybersecuritykit.access.systems.zanzibar.zanzibar_check`
answers checks under a namespace configuration and returns the path of tuples
that grants access. The data model and the three rewrite rules are kept;
intersections and exclusions, snapshot consistency with zookies, and the
Leopard index are left out.

*References:* R. Pang et al., "Zanzibar: Google's consistent, global
authorization system", *2019 USENIX Annual Technical Conference*, 33–46
(2019).

.. minigallery:: ../../examples/access/policies/plot_17_zanzibar_rebac.py
