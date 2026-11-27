Exercises: cybersecuritykit.network
===================================

Each problem comes from the exercise at the end of a gallery example. Try it
in the example's notebook first, then open the solution. Every solution is
run by the documentation build, so its code is known to work.

1. ARP poisoning: how often must the attacker lie?
--------------------------------------------------

From :doc:`/api/gallery/network/spoofing/plot_01_arp_cache_poisoning`.
Lengthen ``poison_interval`` towards ``refresh_interval`` and find where the
intercepted fraction drops below one half. Explain why the answer depends on
the ratio of the two intervals.

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> def intercepted(poison_interval):
      ...     runs = [
      ...         network.arp_poison(duration=3600, poison_interval=poison_interval, seed=s)
      ...         for s in range(10)
      ...     ]
      ...     return round(sum(run.fraction for run in runs) / len(runs), 2)
      >>> {interval: intercepted(interval) for interval in (10, 20, 30, 40, 60)}
      {10: 0.84, 20: 0.65, 30: 0.52, 40: 0.34, 60: 0.22}

   The fraction crosses one half where the two intervals are equal, at 30
   seconds. Each genuine reply cleans the cache until the attacker's next
   forgery, on average half a poison interval later, so for
   :math:`\tau_a \le \tau_g` the victim is intercepted for about
   :math:`1 - \tau_a / 2\tau_g` of the time; for :math:`\tau_a > \tau_g` each
   forgery lasts only until the next refresh, about :math:`\tau_g / 2\tau_a`.
   Only the ratio enters, so a gateway that answers twice as often forces the
   attacker to lie twice as often, which costs it nothing.

2. Morris: guessing around other clients
----------------------------------------

From :doc:`/api/gallery/network/spoofing/plot_02_morris_sequence_prediction`.
The attacker's probe and the forged SYN are one second and one connection
apart. List the ISNs a 4.2BSD server could have chosen if up to two other
clients connected in between, and say how many guesses that costs.

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> [
      ...     network.initial_sequence_number("bsd42", time=1.0, connections=1 + others)
      ...     for others in range(3)
      ... ]
      [192, 256, 320]

   Each extra connection adds 64, so the ISN is one of three values and the
   attacker needs three guesses: three forged ACKs, one per candidate. The
   clock part is the same for all of them, because the server ticks at a
   fixed rate. Under RFC 1948 the forged connection's ISN depends on a keyed
   hash of its own four-tuple, and no number of probes narrows it.

3. Bellovin: the route the skeptic let through
----------------------------------------------

From :doc:`/api/gallery/network/routing/plot_01_bellovin_rip_host_route`.
The skeptical router still accepted ``198.51.100.128/25``. Which servers does
that route steal, and what further check would refuse it?

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> table = network.RoutingTable(
      ...     (
      ...         network.Route("192.0.2.0/24", "192.0.2.1", 0, "connected"),
      ...         network.Route("203.0.113.0/24", "198.51.100.1", 2, "rip"),
      ...     )
      ... )
      >>> attacker = "198.51.100.66"
      >>> adverts = [("203.0.113.10/32", 0), ("192.0.2.0/24", 0), ("198.51.100.128/25", 3)]
      >>> update = network.rip_update(table, adverts, sender=attacker, skeptical=True)
      >>> [r.prefix for r in update.accepted]
      ['198.51.100.128/25']
      >>> update.table.lookup("198.51.100.200").next_hop == attacker
      True
      >>> update.table.lookup("203.0.113.10").next_hop
      '198.51.100.1'

   The route captures the 128 addresses 198.51.100.128 to 198.51.100.255,
   the upper half of the attacker's own neighbour network. It is not a host
   route and not a network the router is attached to, so Bellovin's two tests
   pass it. Refusing it needs knowledge of who may announce what: a
   per-neighbour filter that accepts from each neighbour only the prefixes it
   is known to serve, the idea that RPKI later brought to BGP.

4. The YouTube hijack: where validation is deployed
---------------------------------------------------

From :doc:`/api/gallery/network/routing/plot_02_youtube_bgp_hijack`. Make
three ASes far from the attacker validators instead of its neighbours, and
compare the hijacked fraction. Why does where validation is deployed matter
as much as how much of it there is?

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> graph = network.random_as_graph(12, extra_links=6, seed=1)
      >>> victim, attacker = graph.asns[0], graph.asns[7]
      >>> distance, frontier = {attacker: 0}, [attacker]
      >>> while frontier:
      ...     nxt = []
      ...     for asn in frontier:
      ...         for n in graph.neighbours(asn):
      ...             if n not in distance:
      ...                 distance[n] = distance[asn] + 1
      ...                 nxt.append(n)
      ...     frontier = nxt
      >>> others = [asn for asn in graph.asns if asn not in (victim, attacker)]
      >>> far = sorted(others, key=lambda asn: -distance[asn])[:3]
      >>> [distance[asn] for asn in far]
      [4, 3, 2]
      >>> def hijacked(validators):
      ...     return network.bgp_hijack(
      ...         graph, victim=victim, attacker=attacker, more_specific=True,
      ...         validators=validators,
      ...     ).fraction
      >>> hijacked(far), hijacked(graph.neighbours(attacker))
      (0.7, 0.0)

   Three validators at the attacker's neighbours stop the hijack outright,
   because every route out of the attacker passes through one of them. Three
   at the edge protect only themselves and anyone who reaches the victim
   through them, and 70% of the graph still follows the bogus /25. A
   validator filters for everyone behind it, so deployment at large transit
   providers, which sit between most attackers and most of the Internet, is
   worth far more than the same count at stub networks.

5. Packet filters: a UDP reply
------------------------------

From :doc:`/api/gallery/network/firewalls/plot_01_packet_filters`. Add a UDP
DNS reply from ``203.0.113.53`` port 53 to the client. Which filter admits
it, which rule decides, and why does "established" not help?

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> inside = "192.0.2.0/24"
      >>> rules = [
      ...     network.FirewallRule("allow", "tcp", src=inside, name="outbound"),
      ...     network.FirewallRule("allow", "tcp", dst=inside, established=True, name="replies"),
      ... ]
      >>> reply = network.Packet(0.0, "203.0.113.53", "192.0.2.10", "udp", 53, 40000, "")
      >>> for stateful in (False, True):
      ...     result = network.filter_packets(rules, [reply], stateful=stateful)
      ...     print(result.decisions, result.matched)
      ('deny',) (None,)
      ('deny',) (None,)

   Neither filter admits it, and no rule decides: both rules are for TCP, so
   the default deny applies. "Established" is a test of TCP's ACK bit, and
   UDP has no handshake, no ACK and no connection to remember. To let DNS
   replies in, a stateless filter must allow inbound UDP from port 53, which
   anyone can forge, and a stateful filter must track UDP "pseudo-connections"
   by their addresses and ports with a timeout, as later firewalls did.

6. Rule anomalies: removing the shadow
--------------------------------------

From :doc:`/api/gallery/network/firewalls/plot_02_rule_anomalies`. Reorder
the rules so that no shadowing remains while every packet still gets the
decision the administrator meant. Check with
:func:`~cybersecuritykit.network.systems.anomalies.rule_anomalies`.

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> Rule = network.FirewallRule
      >>> rules = [
      ...     Rule("allow", "tcp", src="198.51.100.7/32", name="partner"),
      ...     Rule("deny", "tcp", src="198.51.100.0/24", name="block-net"),
      ...     Rule("allow", "tcp", dport=(80, 80), name="web"),
      ...     Rule("allow", "tcp", dst="192.0.2.80/32", dport=(80, 80), name="web-server"),
      ...     Rule("deny", "tcp", dport=(1, 1023), name="low-ports"),
      ...     Rule("allow", "udp", dport=(53, 53), name="dns"),
      ...     Rule("allow", "udp", name="udp"),
      ... ]
      >>> found = network.rule_anomalies(rules)
      >>> "shadowing" in {anomaly.kind for anomaly in found}
      False
      >>> [(a.kind, rules[a.first].name, rules[a.second].name) for a in found][:1]
      [('generalization', 'partner', 'block-net')]

   The partner rule was meant as an exception to the blocked network, so it
   must come first. The pair becomes a *generalization*, which Al-Shaer and
   Hamed treat as a warning rather than an error: an exception above a broad
   rule is the usual way to write "everyone in this network except one host".
   The correlations, redundancies and other generalizations remain; deleting
   the redundant ``web-server`` and ``dns`` rules would clear two more
   without changing any decision.

7. SYN cookies: how long a cookie lives
---------------------------------------

From :doc:`/api/gallery/network/flooding/plot_01_syn_cookies`. The timestamp
field is 5 bits of 64-second periods. How old can an ACK be before
:func:`~cybersecuritykit.network.systems.synflood.check_syn_cookie` must reject it, and what
does the wrap-around at 32 periods let an attacker do?

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> secret = b"demo secret"
      >>> four_tuple = ("192.0.2.10", 40000, "203.0.113.10", 80)
      >>> cookie = network.syn_cookie(secret, four_tuple, mss=1460, time=10.0)
      >>> [network.check_syn_cookie(secret, four_tuple, cookie + 1, time=t) for t in (127.0, 128.0)]
      [1460, None]
      >>> print(network.check_syn_cookie(secret, four_tuple, cookie + 1, time=10.0 + 32 * 64))
      None

   A cookie is good in the period it was made and the next one, so an ACK is
   accepted for between 64 and 128 seconds depending on when in its period
   the SYN arrived; this one, made at 10 s, expires at 128 s. After 32 periods
   (2048 s) the 5-bit field reads the same again, but the wrap-around gives
   the attacker nothing: the field only tells the server *which* counter to
   check, and the keyed hash covers the full counter, so an old cookie
   replayed 2048 s later fails the hash.

8. Smurf: amplification is a head count
---------------------------------------

From :doc:`/api/gallery/network/flooding/plot_02_smurf`. Show that the
amplification equals the mean number of hosts that answer, then find the
bandwidth that reaches a victim if the attacker sends 1 Mbit/s through five
such networks.

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> attack = network.smurf_attack(hosts=100, respond=0.9, seed=1)
      >>> attack.reply_bytes / attack.request_bytes == attack.replies / attack.requests
      True
      >>> attack.amplification, 100 * 0.9
      (89.02, 90.0)
      >>> round(attack.amplification * 1e6 / 1e6, 1)  # Mbit/s at the victim
      89.0

   An echo reply carries the request's payload back, so each reply is the
   size of the request and the byte ratio is the reply count per request:
   89.02 here, against the 90 expected from 100 hosts answering with
   probability 0.9. Bandwidth scales the same way, so 1 Mbit/s spread over
   five such networks delivers about 89 Mbit/s to the victim; spreading only
   keeps each amplifier's uplink below saturation. Sending 1 Mbit/s to *each*
   of the five would deliver about 445 Mbit/s.

9. Amplification: can DNS beat CharGen?
---------------------------------------

From :doc:`/api/gallery/network/flooding/plot_03_rossow_amplification`. How
many records must the DNS response carry for its BAF to pass that of
CharGen? Use :func:`~cybersecuritykit.network.systems.amplification.dns_amplification` and check
the answer against the 512-byte limit of classic DNS over UDP.

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> chargen = network.AMPLIFICATION_FACTORS["chargen"]
      >>> chargen
      358.8
      >>> [network.dns_amplification(records=n).response_bytes for n in (1, 2, 29, 30)]
      [50, 66, 498, 514]
      >>> round(network.dns_amplification(records=255).factor, 1)
      121.0
      >>> (chargen * 34 - 34) / 16
      760.325

   Each record adds 16 bytes to a 34-byte response, so the factor is
   :math:`(34 + 16n)/34` and passes CharGen only for :math:`n \ge 761`
   records, beyond the 255 the model allows and far beyond the 29 that fit in
   512 bytes, where the factor is only 14.6. Real DNS amplification relies on
   EDNS0, which raises the UDP limit to 4096 bytes, and on large records such
   as DNSSEC signatures and ``ANY`` answers; Rossow's 28.7 is a measured mean
   over open resolvers, not the best case.

10. Dyn: capacity without retries
---------------------------------

From :doc:`/api/gallery/network/flooding/plot_04_dyn_ddos_capacity`. With
retries switched off, the fraction answered has a closed form. Derive it and
check it against :func:`~cybersecuritykit.network.systems.ddos.ddos_capacity` for the
default loads.

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> result = network.ddos_capacity(retries=0)
      >>> capacity, attack, legit = 5 * 200_000.0, 100_000 * 20.0, 200_000.0
      >>> abs(result.served - min(1.0, capacity / (attack + legit))) < 1e-10
      True
      >>> round(result.served, 4), round(result.resolved, 4)
      (0.4545, 0.4545)

   With :math:`r = 0` the sum over retries has one term, so
   :math:`s = \min(1, mc / (A + L))`: one million queries a second of
   capacity against 2.2 million offered, or 0.4545. With no second attempt a
   lookup resolves only if its one query is answered, so ``resolved`` equals
   ``served``. Retries raise ``resolved`` at the price of more load, which
   is why the fixed point with retries needs iteration.

11. Port scans: telling Windows apart
-------------------------------------

From :doc:`/api/gallery/network/scanning/plot_01_nmap_scan_types`. Combine
the FIN scan and the SYN scan of the Windows host to tell it apart from an
RFC 793 host. Which ports give the answer away?

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> ports = [21, 22, 80]
      >>> hosts = {
      ...     "windows": network.HostStack("203.0.113.21", open_ports=(22, 80), style="windows"),
      ...     "rfc793": network.HostStack("203.0.113.20", open_ports=(22, 80)),
      ... }
      >>> for name, host in hosts.items():
      ...     fin = dict(network.port_scan(host, ports, kind="fin", seed=1).states)
      ...     syn = dict(network.port_scan(host, ports, kind="syn", seed=1).states)
      ...     print(name, [p for p in ports if fin[p] == "closed" and syn[p] == "open"])
      windows [22, 80]
      rfc793 []

   An RFC 793 port cannot be closed to a FIN and open to a SYN, so any port
   that is gives the stack away. The open ports 22 and 80 do it; the closed
   port 21 looks the same on both hosts. Fyodor used exactly such
   disagreements between probes to fingerprint operating systems in Nmap.

12. ZMap: primitive roots
-------------------------

From :doc:`/api/gallery/network/scanning/plot_02_zmap`. The order needs only
:math:`g`, :math:`x_0` and the current element. Show that :math:`g = 3` is a
primitive root mod 257 and count the primitive roots a seed can choose from.

.. dropdown:: Solution

   .. doctest::

      >>> sorted(pow(3, k, 257) for k in range(256)) == list(range(1, 257))
      True
      >>> sum(len({pow(g, k, 257) for k in range(256)}) == 256 for g in range(1, 257))
      128

   The powers of 3 visit all 256 nonzero residues, so 3 generates the group.
   A cyclic group of order :math:`n` has :math:`\varphi(n)` generators, and
   :math:`\varphi(256) = 128`: every odd power of 3. Since 257 is a Fermat
   prime, a residue is a primitive root exactly when it is not a square, so
   half of them qualify. For ZMap's :math:`p = 2^{32} + 15` the group order is
   :math:`2^{32} + 14`, with about :math:`10^9` generators to choose from.

13. Packet marking: the best marking probability
------------------------------------------------

From :doc:`/api/gallery/network/traceback/plot_01_packet_marking`. For a
25-hop path, find the :math:`p` that minimizes
:func:`~cybersecuritykit.network.systems.marking.marking_bound`, and compare it with
:math:`1/d`.

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> bound, p = min((network.marking_bound(25, k / 1000), k / 1000) for k in range(1, 200))
      >>> p, round(bound)
      (0.04, 214)

   The bound is smallest where :math:`p(1-p)^{d-1}` is largest. Setting its
   derivative to zero gives :math:`(1-p)^{d-2}(1 - dp) = 0`, so
   :math:`p = 1/d = 0.04`, the farthest router's best chance of having its
   mark survive. Savage et al. chose :math:`p = 1/25` for this reason:
   few attack paths are longer than 25 hops.

14. Backscatter: the spread of a small telescope
------------------------------------------------

From :doc:`/api/gallery/network/traceback/plot_02_backscatter`. The count a
telescope sees is binomial. Work out the standard deviation of the estimate
for a /16 telescope and a 60-second, 1000-pps attack, and check it against
the simulation.

.. dropdown:: Solution

   .. doctest::

      >>> import math
      >>> network = csk.network
      >>> sent, q = 60_000, 2.0**-16
      >>> round(sent * q, 3)
      0.916
      >>> theory = (1 / (q * 60)) * math.sqrt(sent * q * (1 - q))
      >>> round(theory)
      1045
      >>> rates = [network.backscatter(telescope_bits=16, seed=s).estimated_rate for s in range(200)]
      >>> mean = sum(rates) / len(rates)
      >>> spread = math.sqrt(sum((r - mean) ** 2 for r in rates) / (len(rates) - 1))
      >>> 0.8 < spread / theory < 1.2
      True

   A /16 sees each reply with probability :math:`q = 2^{-16}`, so the count
   is binomial with mean :math:`nq \approx 0.92` and standard deviation
   :math:`\sqrt{nq(1-q)}`. Scaling by :math:`1/(qT)` gives an estimate whose
   standard deviation, about 1045 pps, exceeds the true rate: most runs see
   zero or one packet. A /16 telescope can say that an attack is large but
   not how large, which is why Moore, Voelker and Savage used a /8.

15. Kaminsky: buying back the hour
----------------------------------

From :doc:`/api/gallery/network/dns/plot_01_kaminsky`. With random source
ports, how many forged answers per race would bring Kaminsky's expected time
back down to one hour at ten queries a second? Is that rate plausible?

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> space = 2**16 * 64512
      >>> races = 3600 * 10
      >>> space / races
      117440.512
      >>> attack = network.dns_cache_poisoning(randomize_ports=True, spoofs=117441, seed=1)
      >>> attack.expected_races < races
      True

   Random ports multiply the space by 64512, so an hour of ten races a second
   needs about 117,441 forged answers per race, over a million packets a
   second at 0.1 s per race. That is a gigabit-scale flood, sustained for an
   hour, aimed at one resolver, which notices: port randomization did not
   make poisoning impossible, it made it loud. DNSSEC is what removes the
   race.

16. DNS over HTTPS: shared hosting
----------------------------------

From :doc:`/api/gallery/network/dns/plot_02_doh`. Keep ECH, put two names on
each address, and drop ``chat`` from the visits. How many names does the
observer learn, which ones, and why?

.. dropdown:: Solution

   .. doctest::

      >>> network = csk.network
      >>> labels = ["news", "mail", "shop", "bank", "video", "maps", "docs"]
      >>> names = [network.host_name(label) for label in labels]
      >>> view = network.doh_observer(names, transport="doh", ech=True, hosts_per_address=2, seed=1)
      >>> view.identified
      ('docs.example.test',)

   With ECH neither the lookup nor the handshake names the site, so only the
   destination address can. Two names share each address, and the seven
   visits fill three addresses with pairs; ``docs`` was paired with
   ``chat``, which was not visited, so it is alone among the visits on its
   address and the observer learns it. Shared hosting hides a site only
   behind other sites the user also visits, which is why large CDNs, where
   thousands of names share an address, give ECH its strength.
