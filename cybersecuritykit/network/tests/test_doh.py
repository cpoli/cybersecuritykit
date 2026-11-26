"""What an on-path observer sees with plain DNS, DNS over HTTPS and ECH, through the public API."""

import pytest

import cybersecuritykit as csk

network = csk.network
SITES = [network.host_name(label) for label in ("news", "mail", "shop", "bank", "forum", "wiki")]
VISITS = SITES + SITES[:2]


def test_plain_dns_shows_every_name():
    view = network.doh_observer(VISITS, transport="udp53")
    assert view.visited == tuple(SITES)
    assert view.from_dns == tuple(SITES)
    assert view.identified == tuple(SITES) and view.fraction == 1.0


def test_doh_hides_queries_but_sni_still_names_the_site():
    view = network.doh_observer(VISITS)
    assert view.transport == "doh" and view.from_dns == ()
    assert view.from_sni == tuple(SITES)
    assert view.fraction == 1.0


def test_with_ech_dedicated_addresses_still_give_names_away():
    view = network.doh_observer(VISITS, ech=True)
    assert view.from_sni == ()
    assert view.from_address == tuple(SITES)
    assert view.fraction == 1.0
    assert len({address for _, address in view.hosting}) == len(SITES)


def test_shared_hosting_is_what_finally_hides_the_name():
    view = network.doh_observer(VISITS, ech=True, hosts_per_address=3)
    assert view.from_address == () and view.identified == () and view.fraction == 0.0
    # Six names, three per address: two addresses, every name ambiguous.
    assert len({address for _, address in view.hosting}) == 2
    partial = network.doh_observer(SITES[:4], ech=True, hosts_per_address=3)
    # The fourth name sits alone on the second address.
    assert len(partial.from_address) == 1


def test_hosting_is_seeded_and_uses_documentation_addresses():
    a = network.doh_observer(VISITS, ech=True, hosts_per_address=2, seed=4)
    assert a == network.doh_observer(VISITS, ech=True, hosts_per_address=2, seed=4)
    assert all(address.startswith("203.0.113.") for _, address in a.hosting)
    assert [name for name, _ in a.hosting] == sorted(SITES)


def test_doh_validation():
    with pytest.raises(ValueError, match="transport"):
        network.doh_observer(VISITS, transport="dot")
    with pytest.raises(ValueError, match="names"):
        network.doh_observer([])
    with pytest.raises(ValueError, match=".test"):
        network.doh_observer(["www.example.com"])
    with pytest.raises(ValueError, match="hosts_per_address"):
        network.doh_observer(VISITS, hosts_per_address=0)
    with pytest.raises(ValueError, match="at most"):
        network.doh_observer([network.host_name(f"h{i}") for i in range(256)])
