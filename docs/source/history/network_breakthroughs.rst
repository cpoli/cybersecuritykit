Network security: breakthroughs
===============================

.. include:: /_generated/nav/network.rst

.. epigraph::

   "Be conservative in what you do, be liberal in what you accept from
   others."
   -- Jon Postel, RFC 761, *DoD Standard Transmission Control Protocol*, 1980

The Internet's protocols were written for a network of colleagues. ARP,
TCP, RIP, DNS and BGP all believe what they are told: an address in a header,
a route in an announcement, an answer that matches a question. Each entry on
this page is a moment when someone showed what that trust costs, by forging
the thing believed, or by flooding a service with traffic it could not tell
from the real thing, and the defence that followed: firewalls, cookies,
filters, randomness, signatures and capacity.

This chronology traces the ideas behind :mod:`cybersecuritykit.network`, from
RFC 826's ARP of 1982 to DNS over HTTPS in 2018. Everything runs on simulated
hosts, routers and links: addresses come from the RFC 5737 documentation
blocks, names end in ``.test``, AS numbers come from RFC 5398 and MACs from
RFC 7042, and no example opens a socket. Each entry states the problem, gives
the mechanism and its key equation, and links the code and a gallery example
that reproduce it. The synthetic traffic generators of
:mod:`cybersecuritykit.network.systems.traffic` feed the examples here and
the detectors of :mod:`cybersecuritykit.detection`. Topics shared with
blockchainkit, keyed hashing and the eclipse attacks that routing hijacks
enable, are taught there in full and only summarized here.

.. contents:: Timeline
   :local:
   :depth: 1

1982 -- ARP and cache poisoning
-------------------------------

The Address Resolution Protocol maps an IPv4 address to the Ethernet address
that frames must carry on the local wire. David Plummer's RFC 826 gave every
host a cache and a reception algorithm with a *merge* step: if the sender's
IP address is already in the cache, its hardware address is overwritten,
whether or not the packet was meant for this host, and only then is a new
sender added if the packet *was* for it. Nothing in the packet is
authenticated. An attacker on the LAN who sends replies that claim the
gateway's IP with its own MAC rewrites every listener's entry, and relays
their traffic until the real gateway speaks again. Bellovin's 1989 survey
listed ARP among the protocols that trust whatever they hear; static entries
for the gateway are the classic defence.

With the attacker re-poisoning every :math:`\tau_a` seconds and the gateway
refreshing every :math:`\tau_g`, each refresh leaves the cache clean until
the next forgery, on average :math:`\tau_a/2` later, so for
:math:`\tau_a \le \tau_g`:

.. math::

   \text{cache}[\text{ip}] \leftarrow \text{mac}_\text{sender}
   \quad\text{whenever ip} \in \text{cache}, \qquad
   \Pr[\text{intercepted}] \approx 1 - \frac{\tau_a}{2\tau_g} .

*Implementation:* :func:`cybersecuritykit.network.systems.arp.arp_receive`
applies RFC 826's merge rule to one packet, and
:func:`cybersecuritykit.network.systems.arp.arp_poison` runs a timed LAN of
victim, gateway and attacker under the ``"rfc826"`` and ``"static"`` cache
policies; MACs come from the RFC 7042 documentation block and frames are
counted, not sent.

*References:* D. C. Plummer, "An Ethernet Address Resolution Protocol",
RFC 826 (November 1982). `RFC <https://www.rfc-editor.org/rfc/rfc826>`__.
S. M. Bellovin, "Security problems in the TCP/IP protocol suite", *ACM SIGCOMM
Computer Communication Review* 19(2), 32–48 (1989).

.. minigallery:: ../../examples/network/spoofing/plot_01_arp_cache_poisoning.py

1985 -- Morris's TCP sequence-number prediction
-----------------------------------------------

A TCP connection is opened by a three-way handshake, and the server's
SYN-ACK carries an *initial sequence number* (ISN) that the client must
acknowledge. Hosts that trusted each other by address, through the Berkeley
``rsh`` family, assumed that only the real peer could see that number.
Robert T. Morris showed that 4.2BSD chose ISNs from a global counter that
grew by 128 every second and 64 every connection. The attacker opens one
genuine connection to read the counter, then sends a SYN that claims to come
from a trusted host *T*. The SYN-ACK goes to *T*, unseen, but the attacker
can predict it and acknowledge blind. *T* would answer the stray SYN-ACK
with a reset, so the attacker silences it first.

.. math::

   \text{ISN}_\text{4.2BSD}(t, c) = 128\,t + 64\,c \pmod{2^{32}}, \qquad
   \text{ISN}_\text{RFC 1948} = M(t) + F(\text{4-tuple}, \text{secret}).

RFC 1948 (1996) kept the clock :math:`M` but added a keyed hash :math:`F` of
the connection's addresses and ports, so the attacker's own connection says
nothing about a connection that claims to come from *T*.

*Implementation:* :func:`cybersecuritykit.network.systems.tcp.initial_sequence_number`
implements both schemes, with HMAC-SHA256 as :math:`F`, and
:func:`cybersecuritykit.network.systems.tcp.sequence_prediction` runs the
probe, the guesses and the trusted host's reset; only the sequence numbers
are modelled, and no command is ever injected.

*References:* R. T. Morris, "A weakness in the 4.2BSD Unix TCP/IP software",
AT&T Bell Laboratories Computing Science Technical Report 117 (1985).
S. Bellovin, "Defending against sequence number attacks", RFC 1948 (1996).
`RFC <https://www.rfc-editor.org/rfc/rfc1948>`__.

.. minigallery:: ../../examples/network/spoofing/plot_02_morris_sequence_prediction.py

1989 -- Bellovin's forged RIP host routes
-----------------------------------------

Steven Bellovin's "Security problems in the TCP/IP protocol suite" went
through the Internet's protocols one by one and asked what each believed
without proof. RIP (RFC 1058), the distance-vector routing protocol of the
day, believed every response: a router adds one hop to each advertised
metric and installs the route if it is new, shorter, or from the neighbour it
already uses. An attacker on any attached network can advertise a host
route, a ``/32``, to one server. Forwarding uses the longest matching prefix,
so that server's traffic goes to the attacker while every other address
still routes normally, and nobody else notices. Bellovin's defence was
skepticism: refuse host routes, and routes to networks the router is itself
attached to.

.. math::

   \text{metric}' = \min(\text{metric} + 1, 16), \qquad
   \text{route}(a) = \arg\max_{r \ni a} \text{prefixlen}(r).

*Implementation:* :func:`cybersecuritykit.network.systems.routing.rip_update`
applies one RIP response to a
:class:`~cybersecuritykit.network.core.base.RoutingTable`, with
``skeptical=True`` for Bellovin's checks; there are no timers, split horizon
or triggered updates.

*References:* S. M. Bellovin, "Security problems in the TCP/IP protocol
suite", *ACM SIGCOMM Computer Communication Review* 19(2), 32–48 (1989).
C. Hedrick, "Routing Information Protocol", RFC 1058 (1988).

.. minigallery:: ../../examples/network/routing/plot_01_bellovin_rip_host_route.py

1994 -- Cheswick and Bellovin's packet filters
----------------------------------------------

After the Morris worm of 1988 and a year of watching an attacker probe AT&T's
gateway, William Cheswick and Steven Bellovin wrote *Firewalls and Internet
Security*, the first book on the subject. A packet filter walks an ordered
list of rules and applies the first that matches; if none does it applies a
default, and the safe default is deny. A stateless filter cannot tell a reply
from a forgery, so to let inside users browse it admits inbound TCP packets
with the ACK bit set, on the theory that they belong to connections opened
from inside. The book is candid that a lone forged ACK passes the same test.
A *stateful* filter remembers the SYNs it let out and admits only packets of
those connections.

.. math::

   \text{decision}(x) = a_{i^*}, \qquad
   i^* = \min\{i : \text{rule}_i \text{ matches } x\},
   \quad a_{i^*} = \text{default if no rule matches}.

*Implementation:* :func:`cybersecuritykit.network.systems.firewall.filter_packets`
runs first-match filtering over
:class:`~cybersecuritykit.network.core.base.FirewallRule` lists, stateless or
with a table of connections opened by allowed SYNs; it has no application
proxies, which the book preferred for most services.

*References:* W. R. Cheswick and S. M. Bellovin, *Firewalls and Internet
Security: Repelling the Wily Hacker* (Reading, MA: Addison-Wesley, 1994).

.. minigallery:: ../../examples/network/firewalls/plot_01_packet_filters.py

1996 -- SYN floods and Bernstein's SYN cookies
----------------------------------------------

A listening TCP stack keeps a *backlog* of half-open connections: each SYN
it answers holds a slot until the client's ACK arrives or a timeout expires,
75 seconds in 4.4BSD. In September 1996 *Phrack* and *2600* published SYN
flooders, and the New York ISP Panix was knocked off the net: spoofed SYNs
from silent addresses filled its backlogs, and genuine clients were refused.
CERT's advisory CA-1996-21 followed. Daniel J. Bernstein's answer was to keep
no state at all once the backlog is full. The server encodes the connection
in its own ISN, the *cookie*, and rebuilds it from the client's ACK, which
must acknowledge cookie + 1.

.. math::

   \text{cookie} = \underbrace{t \bmod 32}_{5\text{ bits}} \,\|\,
   \underbrace{\text{MSS index}}_{3\text{ bits}} \,\|\,
   \underbrace{H_k(\text{4-tuple}, t)}_{24\text{ bits}}, \qquad
   t = \lfloor \text{time} / 64 \rfloor.

The keyed hash is what stops an attacker forging ACKs for connections it
never opened; HMAC, the standard keyed hash, is taught in `blockchainkit's
HMAC entry
<https://cpoli.github.io/blockchainkit/history/crypto_breakthroughs.html#hmac-keyed-hashing-done-right>`__.

*Implementation:* :func:`cybersecuritykit.network.systems.synflood.syn_cookie`
and :func:`cybersecuritykit.network.systems.synflood.check_syn_cookie` make
and check cookies with HMAC-SHA256, and
:func:`cybersecuritykit.network.systems.synflood.syn_flood` simulates a
backlog under attack; the client's own sequence number, which real stacks
add in, is omitted.

*References:* D. J. Bernstein, "SYN cookies" (1996).
`Page <https://cr.yp.to/syncookies.html>`__. CERT Advisory CA-1996-21, "TCP
SYN flooding and IP spoofing attacks" (September 1996).

.. minigallery:: ../../examples/network/flooding/plot_01_syn_cookies.py

1997 -- Fyodor's port-scan types and Nmap
-----------------------------------------

A port scanner asks which services a host offers. The obvious way, connecting
to each port, completes the handshake, so every service logs the visitor.
Fyodor's "The Art of Port Scanning", in *Phrack* 51, collected the subtler
ways to read a port from how the TCP stack answers, and released Nmap to run
them. A *SYN* scan resets after the SYN-ACK, so the application never hears
of it. The *FIN*, *Xmas* and *null* scans use a line of RFC 793: a closed
port answers a segment without SYN, RST or ACK with RST, while an open one
drops it silently. An *ACK* scan asks only whether a filter is in the way.
Stacks that ignored RFC 793, Windows among them, answered RST everywhere and
so gave themselves away.

.. math::

   \text{state}(p) = \begin{cases}
     \text{open} & \text{SYN-ACK to a SYN}, \\
     \text{closed} & \text{RST}, \\
     \text{open}\,|\,\text{filtered} & \text{no answer to FIN, Xmas or null}.
   \end{cases}

*Implementation:* :func:`cybersecuritykit.network.systems.scanning.port_scan`
reads verdicts from a simulated
:class:`~cybersecuritykit.network.core.base.HostStack` for all six scan
types and returns the probe traffic; nothing is sent on any network, and the
targets are RFC 5737 addresses.

*References:* Fyodor, "The Art of Port Scanning", *Phrack* 7(51), article 11
(September 1997). J. Postel, "Transmission Control Protocol", RFC 793 (1981),
p. 65.

.. minigallery:: ../../examples/network/scanning/plot_01_nmap_scan_types.py

1998 -- The Smurf attack and directed broadcasts
------------------------------------------------

An ICMP echo request sent to a network's broadcast address is answered by
every host on that network. If the router in front of the network forwards
such *directed broadcasts* from outside, an attacker who forges the victim's
address as the source turns one request into one reply per host, all aimed at
the victim. The ``smurf`` program did this in 1997, and CERT's advisory
CA-1998-01 of January 1998 asked network operators to stop forwarding
directed broadcasts. RFC 2644 (1999) made that the default for routers,
which closes the attack at the amplifier.

.. math::

   A = \frac{\text{reply bytes}}{\text{request bytes}} = N_\text{respond},
   \qquad B_\text{victim} = A \cdot B_\text{attacker}.

*Implementation:* :func:`cybersecuritykit.network.systems.smurf.smurf_attack`
sends spoofed echo requests into a simulated 198.51.100.0/24 amplifier
network whose hosts answer with a given probability, and returns the
victim's traffic; ``directed_broadcast=False`` is the RFC 2644 router.

*References:* CERT Advisory CA-1998-01, "Smurf IP denial-of-service attacks"
(January 1998). D. Senie, "Changing the default for directed broadcasts in
routers", RFC 2644 (1999). `RFC <https://www.rfc-editor.org/rfc/rfc2644>`__.

.. minigallery:: ../../examples/network/flooding/plot_02_smurf.py

2000 -- Probabilistic packet marking for IP traceback
-----------------------------------------------------

A flood with forged source addresses hides where it comes from, but every
packet still crosses the same routers. Stefan Savage, David Wetherall, Anna
Karlin and Tom Anderson proposed that each router, with a small probability
:math:`p`, write an *edge* into the packet it forwards: its own identity as
``start``, the next router's as ``end``, and a ``distance`` that every later
router increments. The victim sorts the edges it collects by distance and
chains them into the attack path. A mark from the router :math:`k` hops away
survives with probability :math:`p(1-p)^k`, so the farthest router is the
rarest coupon in a coupon-collector problem:

.. math::

   E[X] < \frac{\ln d}{p(1-p)^{d-1}}.

With the harmonic number :math:`H_d` in place of :math:`\ln d` this is a
strict bound; the paper's form is the estimate usually quoted.

*Implementation:* :func:`cybersecuritykit.network.systems.marking.packet_marking`
runs edge sampling along one path of routers until the path can be rebuilt,
and :func:`cybersecuritykit.network.systems.marking.marking_bound` evaluates
the paper's bound; marks stay Python tuples rather than being squeezed into
the 16-bit IP identification field.

*References:* S. Savage, D. Wetherall, A. Karlin and T. Anderson, "Practical
network support for IP traceback", *Proc. ACM SIGCOMM 2000*, 295–306. `DOI
<https://doi.org/10.1145/347059.347560>`__.

.. minigallery:: ../../examples/network/traceback/plot_01_packet_marking.py

2001 -- Backscatter analysis
----------------------------

A victim of a flood with random forged sources answers each packet, with a
SYN-ACK, a reset or an ICMP error, to the forged address. Those replies, the
*backscatter*, land uniformly over the IPv4 space. David Moore, Geoffrey
Voelker and Stefan Savage watched a /8 *network telescope*, one 256th of all
addresses, and so saw a 256th of every such victim's replies. Scaling up gave
each attack's rate:

.. math::

   \hat R = \frac{2^{32}}{n} \cdot \frac{\text{observed}}{T},

where :math:`n` is the number of monitored addresses and :math:`T` the time
observed. Over three weeks of February 2001 they inferred more than 12,000
attacks on more than 5,000 targets, the first measurement of denial of
service across the whole Internet.

*Implementation:* :func:`cybersecuritykit.network.systems.backscatter.backscatter`
draws spoofed sources as 32-bit integers, counts those inside a telescope of
``telescope_bits`` and returns the estimate; ``reply`` shows how a victim
that answers only some packets biases it low.

*References:* D. Moore, G. M. Voelker and S. Savage, "Inferring Internet
denial-of-service activity", *Proc. 10th USENIX Security Symposium* (2001),
9–22.

.. minigallery:: ../../examples/network/traceback/plot_02_backscatter.py

2004 -- Al-Shaer and Hamed's firewall rule anomalies
----------------------------------------------------

Firewall rule sets grow by accretion, and in a first-match list a rule means
what it means only given every rule above it. Ehab Al-Shaer and Hazem Hamed
compared each pair of rules field by field (protocol, addresses, ports) and
named the four ways a pair can go wrong. *Shadowing*: the later rule matches
only packets the earlier one already caught, with the opposite action, so it
never fires. *Redundancy*: the same with the same action, so it is dead
weight. *Generalization*: the later rule contains the earlier one with the
opposite action, so the earlier is an exception, often meant. *Correlation*:
the rules overlap without either containing the other, with opposite
actions, so their order silently decides the overlap. Their tool found such
anomalies in the rule sets of experienced administrators.

.. math::

   R_j \subseteq R_i,\ a_i \ne a_j,\ i < j \;\Rightarrow\;
   \text{rule } j \text{ is shadowed by rule } i.

*Implementation:* :func:`cybersecuritykit.network.systems.anomalies.rule_anomalies`
classifies every pair of a rule list; it treats each field as a set or an
interval and does not handle rules spread across several firewalls, which
the paper's later work covers.

*References:* E. S. Al-Shaer and H. H. Hamed, "Modeling and management of
firewall policies", *IEEE Transactions on Network and Service Management*
1(1), 2–10 (2004). `DOI <https://doi.org/10.1109/TNSM.2004.4623689>`__.

.. minigallery:: ../../examples/network/firewalls/plot_02_rule_anomalies.py

2008 -- Kaminsky's DNS cache poisoning
--------------------------------------

A caching resolver accepts the first answer that matches its outstanding
query: the same name, the same 16-bit transaction ID, back to the same source
port. An off-path attacker who triggers a lookup can flood the resolver with
forged answers, each guessing an ID, and wins a race with probability
:math:`s/S` for :math:`s` guesses in a space :math:`S`. Until 2008 the TTL was
the defence: once the real answer was cached the attacker had to wait for it
to expire. Dan Kaminsky asked for names that do not exist, each a fresh race,
and put the poison in the forged answer's *authority* section, a referral
that hands the attacker the whole zone. The coordinated fix of July 2008
randomized source ports.

.. math::

   E[\text{races}] = \frac{S}{s}, \qquad
   S = 2^{16} \ \text{or}\ 2^{16} \cdot 64512 \text{ with random ports}.

DNSSEC removes the race altogether by signing the answers.

*Implementation:* :func:`cybersecuritykit.network.systems.dns.dns_cache_poisoning`
runs the classic and Kaminsky attacks for a fixed time and draws each race's
outcome from its exact probability; :mod:`cybersecuritykit.network.utils.dns_wire`
encodes real DNS messages, but no forged packet is built or sent.

*References:* D. Kaminsky, "Black ops 2008: it's the end of the cache as we
know it", Black Hat USA (August 2008); CERT vulnerability note VU#800113
(July 2008). A. Hubert and R. van Mook, "Measures for making DNS more
resilient against forged answers", RFC 5452 (2009).
`RFC <https://www.rfc-editor.org/rfc/rfc5452>`__.

.. minigallery:: ../../examples/network/dns/plot_01_kaminsky.py

2008 -- The YouTube BGP prefix hijack
-------------------------------------

BGP routers believe what their neighbours announce. Any autonomous system can
originate any prefix, and its neighbours pass the route on, each prepending
its own AS number. For the same prefix a router picks the shorter AS path;
for a *more specific* prefix it forwards matching traffic along it whatever
its length. On 24 February 2008 Pakistan Telecom (AS17557), meaning to block
YouTube inside Pakistan, announced 208.65.153.0/24, inside YouTube's
208.65.152.0/22. Its upstream provider passed the announcement on, and most
of the Internet sent YouTube's traffic to Pakistan for about two hours.

.. math::

   \text{hijacked} = \{x : d(x, \text{attacker}) < d(x, \text{victim})\}
   \quad\text{or}\quad \{x : x \text{ reachable from the attacker}\}.

*Route origin validation* (RPKI, RFC 6811) lets an AS check a signed record
of which AS may originate a prefix and drop announcements from any other.
The same hijack against Bitcoin nodes, and the eclipse attacks it enables,
are taught in `blockchainkit's eclipse-attack entry
<https://cpoli.github.io/blockchainkit/history/network_breakthroughs.html#eclipse-attacks>`__.

*Implementation:* :func:`cybersecuritykit.network.systems.bgp.bgp_hijack`
runs shortest-path route selection on a
:func:`~cybersecuritykit.network.systems.bgp.random_as_graph` of RFC 5398
documentation ASNs, with ties to the victim and an optional set of
validators; there are no business relationships, local preference or path
validation.

*References:* RIPE NCC, "YouTube hijacking: a RIPE NCC RIS case study" (March
2008). P. Mohapatra et al., "BGP prefix origin validation", RFC 6811 (2013).
`RFC <https://www.rfc-editor.org/rfc/rfc6811>`__.

.. minigallery:: ../../examples/network/routing/plot_02_youtube_bgp_hijack.py

2013 -- ZMap and Internet-wide scanning
---------------------------------------

Nmap keeps state for every probe in flight and waits for timeouts, so a scan
of all of IPv4 took weeks. Zakir Durumeric, Eric Wustrow and J. Alex
Halderman's ZMap sends one probe per target as fast as the link allows and
keeps no per-target state: it recognizes replies by a keyed MAC of the
destination written into the probe's header fields. To avoid hammering one
network at a time it visits addresses in a pseudorandom order that needs two
integers of state, by walking the cyclic multiplicative group modulo the
prime :math:`p = 2^{32} + 15`. At the gigabit line rate a full scan takes
under an hour, and Internet-wide measurement became routine research.

.. math::

   x_{k+1} = g\,x_k \bmod p, \qquad
   T = \frac{N \cdot \text{ports}}{r}, \quad
   r_\text{GbE} = \frac{10^9}{84 \cdot 8} \approx 1.488 \times 10^6 \text{ pps},

where :math:`g` is a primitive root, so the walk visits every element of
:math:`\{1, \dots, p-1\}` once.

*Implementation:* :func:`cybersecuritykit.network.systems.zmap.cyclic_scan_order`
permutes a documentation prefix with the smallest prime above its size, and
:func:`cybersecuritykit.network.systems.zmap.internet_scan_time` computes
scan times; nothing is sent.

*References:* Z. Durumeric, E. Wustrow and J. A. Halderman, "ZMap: fast
Internet-wide scanning and its security applications", *22nd USENIX Security
Symposium* (2013), 605–620.

.. minigallery:: ../../examples/network/scanning/plot_02_zmap.py

2014 -- Rossow's amplification factors
--------------------------------------

Smurf's arithmetic works with any server that answers a small request with a
large response to a forged address. Christian Rossow's "Amplification hell"
measured fourteen UDP protocols and defined the *bandwidth amplification
factor* from UDP payload lengths. NTP's ``monlist`` command, which lists a
server's last 600 clients, reached 556.9 averaged over all amplifiers, and
carried the record attacks of early 2014; US-CERT's alert TA14-017A tabulated
the factors for operators. The defence that removes every amplifier at once is
source-address validation at the attacker's own network (BCP 38).

.. math::

   \text{BAF} = \frac{\text{len}(\text{UDP payload of the responses})}
                     {\text{len}(\text{UDP payload of the request})}, \qquad
   B_\text{victim} = \text{BAF} \cdot B_\text{attacker}.

*Implementation:* :data:`cybersecuritykit.network.systems.amplification.AMPLIFICATION_FACTORS`
holds the published factors,
:func:`cybersecuritykit.network.systems.amplification.dns_amplification`
measures one from DNS messages encoded byte for byte, and
:func:`cybersecuritykit.network.systems.amplification.reflection_attack`
computes bandwidths; no server is contacted.

*References:* C. Rossow, "Amplification hell: revisiting network protocols
for DDoS abuse", *Network and Distributed System Security Symposium* (2014).
US-CERT Alert TA14-017A, "UDP-based amplification attacks" (January 2014).
P. Ferguson and D. Senie, "Network ingress filtering", RFC 2827 (BCP 38,
2000).

.. minigallery:: ../../examples/network/flooding/plot_03_rossow_amplification.py

2016 -- The Dyn DDoS and capacity planning
------------------------------------------

On 21 October 2016 the managed DNS provider Dyn was flooded in three waves by
the Mirai botnet, made of Internet-of-Things devices (cameras, video
recorders, routers) that still had factory passwords. Sites whose
authoritative name servers sat only at Dyn could not be resolved for hours,
which took down, for many users, a long list of large services. The bots
sent ordinary-looking DNS queries, so filtering was hard, and resolvers whose
lookups failed sent them again, adding legitimate load just when capacity
was short. The lessons were capacity, spread over anycast sites, and name
servers at more than one provider.

With :math:`m` sites of capacity :math:`c`, attack load :math:`A`, legitimate
load :math:`L` and up to :math:`r` retries, every query is answered with the
same probability :math:`s`, and with :math:`f = 1 - s`

.. math::

   s = \min\left(1, \frac{mc}{A + L \sum_{i=0}^{r} f^{i}}\right), \qquad
   \Pr[\text{lookup resolves}] = 1 - f^{\,r+1}.

*Implementation:* :func:`cybersecuritykit.network.systems.ddos.ddos_capacity`
solves the fixed point by iteration from :math:`s = 1` and reports how many
sites would carry the load; real anycast spreads a botnet unevenly, and real
providers filter and rate-limit, which the model does not.

*References:* M. Antonakakis et al., "Understanding the Mirai botnet", *26th
USENIX Security Symposium* (2017), 1093–1110.

.. minigallery:: ../../examples/network/flooding/plot_04_dyn_ddos_capacity.py

2018 -- DNS over HTTPS and what an observer still sees
------------------------------------------------------

Classic DNS sends every query in the clear over UDP port 53, so anyone on the
path, a café's Wi-Fi or an ISP, reads the name of every site a user visits.
DNS over HTTPS (DoH), standardized by Paul Hoffman and Patrick McManus in
RFC 8484 in October 2018, carries the same messages inside HTTPS to a
resolver, and browsers began to enable it in 2019 and 2020. The lookup is
hidden; the visit is not. The TLS handshake to the site names it in the clear
in the Server Name Indication, unless Encrypted Client Hello (ECH) hides it,
and the destination address names it whenever that address serves no other
site the user visits.

.. math::

   \text{learned} = \begin{cases}
     V & \text{plain DNS, or DoH without ECH}, \\
     \{v \in V : h^{-1}(h(v)) \cap V = \{v\}\} & \text{DoH with ECH},
   \end{cases}

where :math:`V` is the set of visited names and :math:`h(v)` the address that
serves :math:`v`: only shared hosting hides the destination.

*Implementation:* :func:`cybersecuritykit.network.systems.doh.doh_observer`
lists what an on-path observer learns from the DNS query, the SNI and the
address for each visit; it models names and addresses, not the packet sizes
and timing that real observers also fingerprint.

*References:* P. Hoffman and P. McManus, "DNS queries over HTTPS (DoH)",
RFC 8484 (October 2018). `RFC <https://www.rfc-editor.org/rfc/rfc8484>`__.
E. Rescorla, K. Oku, N. Sullivan and C. A. Wood, "TLS Encrypted Client Hello",
IETF Internet-Draft draft-ietf-tls-esni.

.. minigallery:: ../../examples/network/dns/plot_02_doh.py
