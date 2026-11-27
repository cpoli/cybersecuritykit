Exercises: cybersecuritykit.access
==================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work. The problems
follow the order of :doc:`the history page </history/access_breakthroughs>`.

.. testsetup:: *

   access = csk.access

1. Capabilities: a reviewer's C-list
------------------------------------

From :doc:`/api/gallery/access/discretionary/plot_01_dennis_van_horn_capabilities`.
Give the reviewer a C-list holding only ``review``. Which of the five
attempts succeed for the reviewer, and why does slot 1 fail even though the
style sheet exists?

.. dropdown:: Solution

   .. doctest::

      >>> review = access.capability("draft", {"read"})
      >>> attempts = [(0, "read"), (0, "write"), (1, "read"), (1, "write"), (2, "read")]
      >>> [access.capability_invoke((review,), i, right) for i, right in attempts]
      [True, False, False, False, False]

   Only reading the draft succeeds. Writing it fails because the attenuated
   capability no longer conveys ``write``. Slot 1 fails for a different
   reason: the reviewer's C-list has one entry, so index 1 names nothing.
   A process can only refer to objects through its own list, so the style
   sheet is not merely forbidden to the reviewer, it cannot even be named.

2. The access matrix: copy flags and revocation
-----------------------------------------------

From :doc:`/api/gallery/access/discretionary/plot_02_lampson_access_matrix`.
Alice wants Carol to be able to share the report too. Which right must she
enter in Carol's cell? After Carol shares it with Dave, Alice revokes
Carol's rights: does Dave keep his?

.. dropdown:: Solution

   .. doctest::

      >>> m = access.access_matrix(
      ...     {("alice", "report"): {"own", "read", "write"}}, subjects=["carol", "dave"]
      ... )
      >>> m = access.matrix_grant(m, "alice", "carol", "report", "read")
      >>> m = access.matrix_grant(m, "alice", "carol", "report", "read*")
      >>> m = access.matrix_grant(m, "carol", "dave", "report", "read")
      >>> for right in ("read", "read*"):
      ...     m = access.matrix_revoke(m, "alice", "carol", "report", right)
      >>> access.matrix_allows(m, "carol", "report", "read")
      False
      >>> access.matrix_allows(m, "dave", "report", "read")
      True

   Carol needs the copy flag ``read*`` as well as ``read``. Revoking Carol
   leaves Dave's right in place: the matrix records who holds what, not who
   granted it, so revocation does not cascade. Alice, as owner, must revoke
   Dave's cell separately, which is why later systems kept a grant graph.

3. The reference monitor: bypass is not the same as violation
-------------------------------------------------------------

From :doc:`/api/gallery/access/kernels/plot_03_anderson_reference_monitor`.
Add a request in which Alice reads the payroll over DMA. Is it a violation?
Explain why ``bypassed`` and ``violations`` count different things.

.. dropdown:: Solution

   .. doctest::

      >>> matrix = access.access_matrix(
      ...     {("bob", "payroll"): {"read"}, ("alice", "payroll"): {"read", "write"}}
      ... )
      >>> trace = [
      ...     access.AccessRequest("alice", "payroll", "read", path="dma"),
      ...     access.AccessRequest("bob", "payroll", "write", path="dma"),
      ... ]
      >>> r = access.reference_monitor(matrix, trace)
      >>> r.bypassed, r.violations, r.audit
      (2, 1, ())

   Alice's read is not a violation, because the matrix allows it, but it is
   still a bypass: nothing checked it and nothing logged it. ``bypassed``
   counts failures of complete mediation, ``violations`` counts the bypasses
   that the policy would have refused. A monitor that is not always invoked
   is unsafe even on the days when nothing forbidden happens, because
   nobody can tell.

4. Bell-LaPadula: the Trojan horse
----------------------------------

From :doc:`/api/gallery/access/lattices/plot_04_bell_lapadula`. Which levels
may a subject at ``(1, {"NATO"})`` both read and write? Show that a Trojan
horse running at that level cannot copy a NUCLEAR document into a NATO one.

.. dropdown:: Solution

   .. doctest::

      >>> levels = access.security_lattice(2, ["NATO", "NUCLEAR"])
      >>> nato = access.security_level(1, {"NATO"})
      >>> nuclear = access.security_level(1, {"NUCLEAR"})
      >>> [lv == nato for lv in levels if access.blp_allows(nato, lv, "read")
      ...  and access.blp_allows(nato, lv, "write")]
      [True]
      >>> access.blp_allows(nato, nuclear, "read")
      False
      >>> both = access.level_join(nato, nuclear)
      >>> access.blp_allows(both, nuclear, "read"), access.blp_allows(both, nato, "write")
      (True, False)

   Only its own level: reading needs the subject to dominate the object,
   writing needs equality. The Trojan horse at secret NATO cannot read the
   NUCLEAR document at all. A process cleared for both reads it at the join
   of the two levels, and from there the \*-property forbids writing down to
   NATO. Whatever the program does, no path from NUCLEAR to NATO exists.

5. Least privilege: an occasional restore
-----------------------------------------

From :doc:`/api/gallery/access/kernels/plot_05_saltzer_schroeder_least_privilege`.
The backup job also has to restore one file into ``home/ann`` once a month.
Add that request to the workload and recompute the audit. Is the write on
``home/bob`` still excess?

.. dropdown:: Solution

   .. doctest::

      >>> matrix = access.access_matrix({
      ...     ("backup", "home/ann"): {"read", "write"},
      ...     ("backup", "home/bob"): {"read", "write"},
      ...     ("backup", "etc"): {"read", "write"},
      ...     ("web", "site"): {"read"},
      ... })
      >>> R = access.AccessRequest
      >>> workload = [R("backup", "home/ann", "read"), R("backup", "home/bob", "read"),
      ...             R("web", "site", "read"), R("web", "logs", "append"),
      ...             R("backup", "home/ann", "write")]
      >>> audit = access.least_privilege_audit(matrix, workload)
      >>> audit.granted, audit.used
      (7, 4)
      >>> sorted(audit.excess.rights("backup", "home/bob")), audit.excess.rights("backup", "home/ann")
      (['write'], frozenset())

   The write on ``home/ann`` is now used, so it leaves the excess, but the
   write on ``home/bob`` and both rights on ``etc`` remain. Least privilege is
   relative to a workload: a right is justified by the requests that need
   it, not by the role the program plays.

6. HRU: a machine that never halts
----------------------------------

From :doc:`/api/gallery/access/safety/plot_06_harrison_ruzzo_ullman_safety`.
Replace the transition on 0 with ``("A", "0"): ("A", "0", "R")``, so the
machine never halts. What does ``hru_safety`` return for ``H`` with
``max_creates=3``? Why does ``exhausted=True`` prove safety only within the
creation bound?

.. dropdown:: Solution

   .. doctest::

      >>> machine = {("A", "1"): ("A", "1", "R"), ("A", "0"): ("A", "0", "R")}
      >>> encoded = access.turing_machine_hru(machine, "A", "H", ["1", "1", "0"])
      >>> r = access.hru_safety(encoded, "H", max_depth=10, max_creates=3)
      >>> r.leaked, r.exhausted, r.states
      (False, True, 6)

   No leak, and the search ran out of states before running out of depth.
   That is a proof only for systems that create at most three new tape
   cells. The machine keeps moving right, so with more creations it would
   keep producing new states forever, and no finite bound settles the
   question in general: this is the reduction from the halting problem that
   makes HRU safety undecidable.

7. Take-grant: reversing an edge
--------------------------------

From :doc:`/api/gallery/access/safety/plot_07_take_grant_model`. Reverse
Alice's edge, so that Bob holds take over Alice. Can Alice still obtain read
over Dave? Check the theorem and give the derivation the rules find.

.. dropdown:: Solution

   .. doctest::

      >>> g = access.take_grant_graph(
      ...     ["alice", "bob", "carol", "dave", "erin"], [],
      ...     [("bob", "alice", "t"), ("carol", "bob", "g"),
      ...      ("carol", "dave", "r"), ("erin", "dave", "w")])
      >>> access.take_grant_can_share(g, "r", "alice", "dave")
      True
      >>> [step.rule for step in access.take_grant_share(g, "r", "alice", "dave").derivation]
      ['create', 'take', 'grant', 'grant', 'take']

   Yes. Islands ignore edge direction, so Alice, Bob and Carol are still one
   island. The derivation is longer: Alice creates a vertex she holds take
   and grant over, Bob takes grant over it from Alice, Carol grants her read
   edge to Bob, Bob grants it into the new vertex, and Alice takes it from
   there. The new vertex is a mailbox that turns Bob's power over Alice into
   a channel towards her.

8. Biba: a category the binaries lack
-------------------------------------

From :doc:`/api/gallery/access/lattices/plot_08_biba_integrity`. Give the
installer the category ``{"signed"}`` but leave the system binaries without
it. Which of the four checks change? Explain in terms of dominance.

.. dropdown:: Solution

   .. doctest::

      >>> installer = access.security_level(1, {"signed"})
      >>> system, download = access.security_level(2), access.security_level(0)
      >>> [access.biba_allows(installer, o, m) for o, m in
      ...  [(system, "read"), (download, "read"), (system, "write"), (download, "write")]]
      [False, False, False, True]

   Only "read system" changes, from allowed to refused. Strict integrity
   lets a subject read an object whose level dominates its own. The system
   level has a higher rank but lacks ``signed``, so it no longer dominates
   the installer, and the two are incomparable. Writing the system is still
   refused, and writing the download is still allowed because the installer
   dominates it.

9. Noninterference: from low to high
------------------------------------

From :doc:`/api/gallery/access/lattices/plot_09_goguen_meseguer_noninterference`.
Check the ``"partitioned"`` machine with high as the observer. Does low
interfere with high? Explain why that is allowed under Bell-LaPadula.

.. dropdown:: Solution

   .. doctest::

      >>> m = access.shared_file_machine("partitioned")
      >>> access.noninterference(m, access.SHARED_FILE_COMMANDS, 3, "high").holds
      True

   The check holds, and trivially so: it purges the users above the
   observer, and nobody is above high. Low may well affect what high sees,
   for instance by writing a file high reads, but that is information
   flowing up, which Bell-LaPadula permits. Noninterference is a statement
   about one direction of flow; the policy says which directions matter.

10. The Orange Book: a C2 system with extras
--------------------------------------------

From :doc:`/api/gallery/access/kernels/plot_10_orange_book_tcsec`. A vendor
adds a formal policy model and a trusted path to the C2 system. What is its
rating, and what does it still need for B2?

.. dropdown:: Solution

   .. doctest::

      >>> features = {"identification_authentication", "discretionary_access_control",
      ...             "audit", "object_reuse", "formal_policy_model", "trusted_path"}
      >>> rated = access.tcsec_rating(features)
      >>> rated.rating, rated.next_class, rated.missing
      ('C2', 'B1', ('informal_policy_model', 'labels', 'mandatory_access_control'))
      >>> b2 = {f for c, fs in access.TCSEC_REQUIREMENTS[:4] for f in fs}
      >>> sorted(b2 - features)
      ['configuration_management', 'covert_storage_analysis', 'informal_policy_model', 'labels', 'mandatory_access_control']

   It stays C2. The classes are cumulative, and B1 requires sensitivity
   labels, mandatory access control and an informal policy model, so B2
   features count for nothing until B1's are in place. For B2 it still needs
   those three plus covert storage channel analysis and configuration
   management.

11. Clark-Wilson: a tamper that keeps the totals
------------------------------------------------

From :doc:`/api/gallery/access/commercial/plot_11_clark_wilson`. Run the
careless policy again with the ``tamper`` amount set to 70. Does the IVP
pass? What does that say about an IVP that checks only totals?

.. dropdown:: Solution

   .. doctest::

      >>> careless = access.clark_wilson_policy(
      ...     {"transfer": {"cash", "payroll"}, "tamper": {"cash"}},
      ...     [("clerk", "transfer", {"cash", "payroll"}), ("clerk", "tamper", {"cash"})])
      >>> requests = [("clerk", "transfer", ("cash", "payroll"), 30),
      ...             ("clerk", "transfer", ("cash", "payroll"), 500),
      ...             ("intern", "transfer", ("cash", "payroll"), 10),
      ...             ("clerk", "tamper", ("cash",), 70)]
      >>> run = access.clark_wilson_run(careless, {"cash": 100, "payroll": 0}, requests)
      >>> dict(run.state), run.valid
      ({'cash': 70, 'payroll': 30}, (True, True, True, True))

   The IVP passes, because setting cash to the 70 it already held changes
   nothing. A different tamper that kept the total, say moving money between
   two accounts without a record, would pass too. An IVP checks only the
   invariants it was written for; the model's real guarantee is that every
   change goes through a certified procedure and is logged, and certifying
   ``tamper`` broke it.

12. The confused deputy: the statistics file
--------------------------------------------

From :doc:`/api/gallery/access/discretionary/plot_12_hardy_confused_deputy`.
The user names ``SYSX/STAT`` as the output. Is that a misuse under
``"acl"``? How would a capability system still let the compiler update its
statistics file for itself?

.. dropdown:: Solution

   .. doctest::

      >>> m = access.hardy_matrix()
      >>> access.confused_deputy(m, "user", "compiler", "SYSX/STAT").misused
      True
      >>> access.confused_deputy(m, "user", "compiler", "SYSX/STAT", mode="capability").written
      False

   Yes. The user has no right to the statistics file, so overwriting it on
   the user's request is the same misuse as overwriting the bill, only less
   costly. With capabilities the compiler keeps its own capability for
   ``SYSX/STAT`` and uses it for its own bookkeeping, while output named by
   the user goes through the capability the user passed. Each write is
   made with the authority of the party that wants it.

13. The Chinese wall: how many companies
----------------------------------------

From :doc:`/api/gallery/access/commercial/plot_13_brewer_nash_chinese_wall`.
Show that no single consultant can ever read both banks, whatever order the
requests come in. What is the largest number of companies one consultant can
read here?

.. dropdown:: Solution

   .. doctest::

      >>> import itertools
      >>> datasets = {"bank_a.xls": "BankA", "bank_b.xls": "BankB",
      ...             "oil_x.doc": "OilX", "oil_y.doc": "OilY"}
      >>> classes = {"BankA": "banks", "BankB": "banks", "OilX": "oil", "OilY": "oil"}
      >>> seen = [set(access.chinese_wall([("c", o, "read") for o in order],
      ...                                 datasets, classes).accessed["c"])
      ...         for order in itertools.permutations(datasets)]
      >>> any({"BankA", "BankB"} <= s for s in seen), max(len(s) for s in seen)
      (False, 2)

   Over all 24 orders, no consultant reads both banks. The first bank read
   puts the other on the far side of the wall, whatever came before. A
   consultant reads at most one company per conflict class, so two here;
   with :math:`k` classes the bound is :math:`k`.

14. RBAC: a new nurse
---------------------

From :doc:`/api/gallery/access/policies/plot_14_ferraiolo_kuhn_rbac`.
Flatten the hospital policy with :func:`~cybersecuritykit.access.systems.rbac.rbac_to_matrix`.
How many matrix cells change when a new nurse joins, and how many RBAC
assignments?

.. dropdown:: Solution

   .. doctest::

      >>> perms = [("nurse", ("chart", "read")), ("doctor", ("chart", "write")),
      ...          ("doctor", ("prescription", "write")), ("auditor", ("log", "read"))]
      >>> users = [("ann", "doctor"), ("bob", "nurse"), ("cy", "auditor")]
      >>> before = access.rbac_policy(users, perms, hierarchy=[("doctor", "nurse")])
      >>> after = access.rbac_policy(users + [("dee", "nurse")], perms,
      ...                            hierarchy=[("doctor", "nurse")])
      >>> sorted(access.rbac_to_matrix(after).rights("dee", "chart"))
      ['read']
      >>> access.rbac_size(after).matrix_entries - access.rbac_size(before).matrix_entries
      1
      >>> access.rbac_size(after).user_roles - access.rbac_size(before).user_roles
      1

   Here both grow by one, because a nurse has a single permission. The
   difference shows when a role carries many permissions: a new doctor adds
   three matrix entries but still one assignment, and a change to what
   nurses may do is one edit to :math:`PA` instead of one per nurse.

15. PolicyMaker: delegating an officer's key
--------------------------------------------

From :doc:`/api/gallery/access/policies/plot_15_blaze_policymaker_trust_management`.
Add a credential in which ``o1`` delegates to ``deputy`` for large payments.
Which pairs of keys now comply? Does ``deputy`` alone?

.. dropdown:: Solution

   .. doctest::

      >>> import itertools
      >>> chain = [
      ...     access.assertion(access.POLICY, ["o1", "o2", "o3"], {"amount": {"large"}}, threshold=2),
      ...     access.assertion("o1", ["deputy"], {"amount": {"large"}}),
      ... ]
      >>> [pair for pair in itertools.combinations(["o1", "o2", "o3", "deputy"], 2)
      ...  if access.compliance_check(chain, pair, {"amount": "large"}).complies]
      [('o1', 'o2'), ('o1', 'o3'), ('o2', 'o3'), ('o2', 'deputy'), ('o3', 'deputy')]
      >>> access.compliance_check(chain, ["deputy"], {"amount": "large"}).complies
      False

   The deputy now stands in for ``o1``, so it can complete a pair with
   ``o2`` or ``o3``, but ``o1`` and the deputy together are still one
   officer and do not comply. Alone, the deputy supports only ``o1``, one
   vote of the two needed. The policy never names the deputy; the officer's
   credential is enough.

16. XACML: making first-applicable deny first
---------------------------------------------

From :doc:`/api/gallery/access/policies/plot_16_xacml_abac`. Reorder the
rules so that first-applicable agrees with deny-overrides on every request.
Is there a request on which the two still differ?

.. dropdown:: Solution

   .. doctest::

      >>> C = access.abac_condition
      >>> permit = access.abac_rule("Permit", [
      ...     C("subject.role", "==", "doctor"), C("subject.ward", "==", "cardio"),
      ...     C("resource.ward", "==", "cardio"), C("action", "==", "read")])
      >>> deny = access.abac_rule("Deny", [C("environment.hour", "<=", 7)])
      >>> first = access.abac_policy([deny, permit], "first-applicable")
      >>> overrides = access.abac_policy([permit, deny], "deny-overrides")
      >>> base = {"subject.role": "doctor", "subject.ward": "cardio", "action": "read"}
      >>> requests = [{**base, "environment.hour": h, "resource.ward": w}
      ...             for h in (3, 10) for w in ("cardio", "neuro")]
      >>> [access.abac_decide(first, r).decision for r in requests]
      ['Deny', 'Deny', 'Permit', 'NotApplicable']
      >>> all(access.abac_decide(first, r).decision == access.abac_decide(overrides, r).decision
      ...     for r in requests)
      True

   Put the Deny rule first. Then whenever a Deny matches, first-applicable
   reaches it before any Permit, and when none matches, the first matching
   Permit decides, exactly as under deny-overrides. With all Deny rules
   listed before all Permit rules the two algorithms agree on every
   request, not only these four.

17. Zanzibar: removing and nesting
----------------------------------

From :doc:`/api/gallery/access/policies/plot_17_zanzibar_rebac`. Remove Bob
from the group with one tuple deletion. How many checks change? Then give
folders the rewrite ``viewer = this + parent's viewer`` and store
``folder:eng#parent@folder:root``. Which one more tuple lets Carol view the
readme?

.. dropdown:: Solution

   .. doctest::

      >>> tuples = ["doc:readme#owner@alice", "doc:readme#parent@folder:eng",
      ...           "folder:eng#viewer@group:eng#member", "group:eng#member@bob"]
      >>> store = [access.relation_tuple(t) for t in tuples]
      >>> config = {"doc": {
      ...     "editor": [("this",), ("computed_userset", "owner")],
      ...     "viewer": [("this",), ("computed_userset", "editor"),
      ...                ("tuple_to_userset", "parent", "viewer")]}}
      >>> access.zanzibar_check(store[:3], config, "doc:readme", "viewer", "bob").allowed
      False
      >>> config["folder"] = {"viewer": [("this",), ("tuple_to_userset", "parent", "viewer")]}
      >>> nested = store + [access.relation_tuple("folder:eng#parent@folder:root"),
      ...                   access.relation_tuple("folder:root#viewer@carol")]
      >>> check = access.zanzibar_check(nested, config, "doc:readme", "viewer", "carol")
      >>> check.allowed, len(check.path)
      (True, 3)

   Deleting ``group:eng#member@bob`` changes one check, Bob as viewer; Bob
   was never an editor. With the folder rewrite, ``folder:root#viewer@carol``
   is enough: the check walks from the readme to its folder, from the
   folder to the root, and finds Carol there. Every document under the root
   inherits her access without one tuple per document, which is how Drive
   folders work.
