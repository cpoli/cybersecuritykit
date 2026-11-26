"""BGP prefix hijacking and route origin validation, through the public network API."""

import pytest

import cybersecuritykit as csk

network = csk.network
A, B, C, D, E, F = network.DOCUMENTATION_ASNS[:6]


def line():
    # A - B - C - D - E, victim at A, attacker at E.
    return network.AsGraph((A, B, C, D, E), ((A, B), (B, C), (C, D), (D, E)))


def test_graph_normalizes_links_and_lists_neighbours():
    graph = network.AsGraph((B, A, C), ((B, A), (C, B)))
    assert graph.asns == (A, B, C)
    assert graph.links == ((A, B), (B, C))
    assert graph.neighbours(B) == (A, C)


def test_an_equal_prefix_splits_the_internet_by_distance():
    result = network.bgp_hijack(line(), victim=A, attacker=E)
    # C is two hops from each origin; ties keep the route heard first, the victim's.
    assert result.hijacked == (D,)
    assert dict(result.routes) == {A: A, B: A, C: A, D: E, E: E}
    assert result.fraction == 1 / 3
    assert result.announced == "198.51.100.0/24"


def test_a_more_specific_prefix_wins_everywhere_it_reaches():
    # Pakistan Telecom, 24 February 2008: a /24 inside YouTube's /22 drew
    # YouTube's traffic worldwide, because routers prefer the longest match.
    result = network.bgp_hijack(line(), victim=A, attacker=E, more_specific=True)
    assert result.hijacked == (B, C, D)
    assert result.fraction == 1.0
    assert result.announced == "198.51.100.0/25"


def test_route_origin_validation_stops_the_hijack_at_validators():
    result = network.bgp_hijack(line(), victim=A, attacker=E, more_specific=True, validators=(C,))
    # C drops the invalid route and does not pass it on, shielding B.
    assert result.hijacked == (D,)
    shielded = network.bgp_hijack(line(), victim=A, attacker=E, validators=(D,))
    assert shielded.hijacked == ()
    assert shielded.fraction == 0.0


def test_path_vector_routing_follows_neighbours_not_the_graph():
    # B validates, so D's only route to the attacker runs through B and is cut;
    # D still reaches the victim through C.
    graph = network.AsGraph((A, B, C, D, E), ((A, C), (C, D), (D, B), (B, E)))
    result = network.bgp_hijack(graph, victim=A, attacker=E, validators=(B,))
    assert result.hijacked == ()
    assert dict(result.routes)[D] == A


def test_random_graphs_are_connected_seeded_and_use_documentation_asns():
    graph = network.random_as_graph(20, extra_links=10, seed=1)
    assert graph == network.random_as_graph(20, extra_links=10, seed=1)
    assert graph.asns == network.DOCUMENTATION_ASNS[:20]
    assert len(graph.links) == 19 + 10
    reached, frontier = {graph.asns[0]}, [graph.asns[0]]
    while frontier:
        for n in graph.neighbours(frontier.pop()):
            if n not in reached:
                reached.add(n)
                frontier.append(n)
    assert reached == set(graph.asns)


def test_more_validators_protect_more_of_a_random_internet():
    graph = network.random_as_graph(32, extra_links=16, seed=2)
    victim, attacker = graph.asns[0], graph.asns[-1]
    fractions = [
        network.bgp_hijack(
            graph,
            victim=victim,
            attacker=attacker,
            more_specific=True,
            validators=graph.asns[1 : 1 + k],
        ).fraction
        for k in (0, 10, 25)
    ]
    assert fractions[0] == 1.0
    assert fractions[0] >= fractions[1] >= fractions[2]
    assert fractions[2] < fractions[0]


def test_bgp_validation():
    with pytest.raises(ValueError, match="asn"):
        network.AsGraph((64495, A), ((64495, A),))
    with pytest.raises(ValueError, match="link"):
        network.AsGraph((A, B), ((A, C),))
    with pytest.raises(ValueError, match="link"):
        network.AsGraph((A, B), ((A, A),))
    with pytest.raises(ValueError, match="link"):
        network.AsGraph((A, B), ((A,),))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="two"):
        network.AsGraph((A,), ())
    with pytest.raises(ValueError, match="victim"):
        network.bgp_hijack(line(), victim=F, attacker=E)
    with pytest.raises(ValueError, match="differ"):
        network.bgp_hijack(line(), victim=A, attacker=A)
    with pytest.raises(ValueError, match="validators"):
        network.bgp_hijack(line(), victim=A, attacker=E, validators=(E,))
    with pytest.raises(ValueError, match="/32"):
        network.bgp_hijack(line(), victim=A, attacker=E, prefix="192.0.2.1/32", more_specific=True)
    with pytest.raises(ValueError, match="n"):
        network.random_as_graph(33)
    with pytest.raises(ValueError, match="extra_links"):
        network.random_as_graph(4, extra_links=4)
