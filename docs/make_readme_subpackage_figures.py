"""Regenerate the README's per-subpackage teaser figures.

    python docs/make_readme_subpackage_figures.py                  # all subpackages
    python docs/make_readme_subpackage_figures.py classical risk   # just these

Writes docs/source/_static/images/readme_<subpackage>.png, three panels each,
at the same size as readme_hero.png (see make_readme_figure.py). README.md
embeds them by their raw.githubusercontent.com URLs so they also render on PyPI.
Each panel repeats a gallery example's setup at a fixed seed.
"""

import random
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

import cybersecuritykit as csk

OUT_DIR = Path(__file__).parent / "source" / "_static" / "images"
SIZE = (15, 4.6)

PASSAGE = (
    "When the messenger reached the northern fort he found the gates closed and the walls "
    "lined with archers who would not let him pass until the captain had read the letter. "
    "The captain was a careful man who trusted nobody, and he held the sealed paper up to "
    "the light before he broke the wax. Inside there were only rows of letters that made "
    "no sense at all, and he called for the old scribe who kept the books of the garrison. "
    "The scribe sat down at the long table with a candle and a sheet of clean paper and "
    "began to count the letters one by one. He noticed that some groups of three letters "
    "appeared again and again at regular distances, and he wrote those distances in a "
    "column at the side of the page. By morning he had found that every distance could be "
    "divided by the same small number, and from that number he guessed the length of the "
    "secret word. Then the rest was only patience, because each column of letters had been "
    "shifted by a single amount and could be solved like the simple ciphers of the market. "
    "When the captain read the message at last he ordered the gates to be opened, and the "
    "soldiers rode out before noon to meet the enemy at the river crossing"
)


def classical(axes):
    from cybersecuritykit.classical import visualizers

    ax1, ax2, ax3 = axes
    visualizers.plot_letter_frequencies(PASSAGE, ax=ax1)
    ax1.set_title("al-Kindi (c. 850): English letter frequencies")

    ciphertext = csk.classical.vigenere_encrypt(PASSAGE, "CIPHER")
    visualizers.plot_coincidence_profile(
        csk.classical.coincidence_profile(ciphertext, max_period=12), ax=ax2
    )
    ax2.set_title("Friedman (1922): the index of coincidence finds the period")

    key = "QWERTYUIOPASDFGHJKLZXCVBNM"
    result = csk.classical.hill_climb_substitution(
        csk.classical.substitution_encrypt(PASSAGE, key), seed=2026, restarts=3
    )
    visualizers.plot_climb_history(result, ax=ax3)
    ax3.set_title("Hill climbing breaks a substitution cipher")


def symmetric(axes):
    from cybersecuritykit.symmetric.visualizers import (
        plot_avalanche,
        plot_block_pattern,
        plot_collisions,
    )

    sym = csk.symmetric
    ax1, ax2, ax3 = axes
    keys = sym.spn_round_keys(4, seed=2026)
    plot_avalanche(
        sym.avalanche(lambda block: sym.spn_encrypt(block, keys), 16, samples=300, seed=1), ax=ax1
    )
    ax1.set_title("Shannon (1949): four SPN rounds avalanche")

    width = 48
    pixels = []
    for y in range(width):
        for x in range(width):
            r2 = (x - 24) ** 2 + (y - 24) ** 2
            pixels.append(0x20 if r2 < 12**2 else 0xC0 if r2 < 18**2 else 0xFF)
    image = b"".join(bytes([p]) * 16 for p in pixels)
    plot_block_pattern(sym.ecb_encrypt(sym.aes_cipher(bytes(range(16))), image), 16, width, ax=ax2)
    ax2.set_title("AES in ECB mode leaks the picture")

    cipher = sym.feistel_cipher(sym.feistel_round_keys(8, 12, seed=2026), 12)
    volumes = [1000, 2000, 4000, 8000, 16000, 32000]
    plot_collisions([sym.sweet32_attack(cipher, b"pw!", blocks=n, seed=1) for n in volumes], ax=ax3)
    ax3.set_title("Sweet32 (2016): birthday collisions in 24-bit blocks")


def pqc(axes):
    from cybersecuritykit.pqc.visualizers import (
        plot_gram_schmidt_profile,
        plot_grover_success,
        plot_shor_distribution,
    )

    ax1, ax2, ax3 = axes
    plot_shor_distribution(csk.pqc.shor_factor(15, base=7, seed=1), ax=ax1)
    ax1.set_title("Shor (1994): period finding factors 15")

    plot_grover_success(csk.pqc.grover_search(8, [42], seed=1), ax=ax2)
    ax2.set_title("Grover (1996): a square-root speed-up")

    rng = random.Random(3)
    basis = [[int(i == j) for j in range(4)] for i in range(4)]
    for _ in range(12):
        i, j = rng.sample(range(4), 2)
        factor = rng.choice([-3, -2, 2, 3])
        basis[i] = [x + factor * y for x, y in zip(basis[i], basis[j], strict=True)]
    plot_gram_schmidt_profile(csk.pqc.lll_reduce(basis), ax=ax3)
    ax3.set_title("LLL (1982): reducing a lattice basis")


def protocols(axes):
    from cybersecuritykit.protocols.visualizers import (
        plot_interval_narrowing,
        plot_ratchet_compromise,
        plot_sequence_diagram,
    )

    prot = csk.protocols
    ax1, ax2, ax3 = axes
    plot_sequence_diagram(
        prot.needham_schroeder(seed=1).transcript, ax=ax1, title="Needham-Schroeder (1978)"
    )

    keys = prot.rsa_keygen(128, seed=0)
    ciphertext = prot.pkcs1_encrypt(keys.public, b"4711", seed=1)
    result = prot.bleichenbacher_attack(
        keys.public, ciphertext, lambda c: prot.pkcs1_conforming(keys.private, c)
    )
    plot_interval_narrowing(result, ax=ax2)
    ax2.set_title("Bleichenbacher (1998): a padding oracle narrows the plaintext")

    plot_ratchet_compromise(prot.ratchet_compromise("AABBBAAB", compromised_at=3, seed=1), ax=ax3)
    ax3.set_title("Double Ratchet (2016): healing after a key theft")


def auth(axes):
    from cybersecuritykit.auth.visualizers import (
        plot_crack_curve,
        plot_far_frr,
        plot_memory_tradeoff,
    )

    au = csk.auth
    ax1, ax2, ax3 = axes
    secrets = au.synthetic_corpus(150, vocabulary_size=200, seed=1996)
    recorded = [
        au.chap_exchange(f"peer{i:03d}", s, identifier=i % 256, seed=i)
        for i, s in enumerate(secrets)
    ]
    words = au.synthetic_vocabulary(200)
    plot_crack_curve(
        {
            "dictionary": au.chap_dictionary_attack(recorded, words),
            "mangled dictionary": au.chap_dictionary_attack(recorded, au.mangle(words, au.RULES)),
        },
        ax=ax1,
    )
    ax1.set_title("Cracking recorded CHAP exchanges offline")

    hashed = au.memory_hard_hash("kabo42", b"16-byte-salt-xyz", 256)
    costs = [au.tradeoff_attack(hashed, stored_every=k) for k in (1, 2, 4, 8, 16)]
    plot_memory_tradeoff(costs, ax=ax2)
    ax2.set_title("Argon2 (2015): saving memory costs time")

    poor = au.iris_scores(400, 400, noise=0.35, seed=1993)
    rates = au.far_frr(poor, [i / 100 for i in range(20, 56)])
    plot_far_frr(rates, au.equal_error_rate(poor), ax=ax3)
    ax3.set_title("Daugman (1993): false accepts against false rejects")


def access(axes):
    from cybersecuritykit.access.visualizers import (
        plot_access_matrix,
        plot_rbac_scaling,
        plot_security_lattice,
    )

    acc = csk.access
    ax1, ax2, ax3 = axes
    plot_access_matrix(acc.hardy_matrix(), ax=ax1)
    ax1.set_title("Lampson (1971) matrix of Hardy's confused deputy")

    levels = acc.security_lattice(2, ["NATO", "NUCLEAR"])
    plot_security_lattice(levels, highlight=[acc.security_level(1, {"NATO"})], ax=ax2)
    ax2.set_title("Bell-LaPadula (1973): a security lattice")

    perms = [(f"role{r}", (f"obj{r}_{k}", "use")) for r in range(5) for k in range(20)]
    users = [10, 50, 100, 200, 400]
    sizes = [
        acc.rbac_size(acc.rbac_policy([(f"u{i}", f"role{i % 5}") for i in range(n)], perms))
        for n in users
    ]
    plot_rbac_scaling(users, sizes, ax=ax3)
    ax3.set_title("Ferraiolo-Kuhn (1992): roles keep policies small")


def software(axes):
    from cybersecuritykit.software.visualizers import (
        plot_aslr_attempts,
        plot_memory_map,
        plot_smash_success,
    )

    sw = csk.software
    ax1, ax2, ax3 = axes
    plot_memory_map(sw.memory_map(sw.fingerd_target(), sw.Mitigations(wx=True)), ax=ax1)
    ax1.set_title("The toy VM's memory under W^X")

    sleds = [0, 4, 8, 12, 16, 24, 32, 40]
    plot_smash_success(
        [sw.stack_smash(sled_length=s, jitter=32, trials=200, seed=1996) for s in sleds], ax=ax2
    )
    ax2.set_title("Aleph One (1996): a NOP sled widens the target")

    plot_aslr_attempts([sw.aslr_brute_force(bits, seed=7) for bits in range(0, 9, 2)], ax=ax3)
    ax3.set_title("PaX ASLR (2001): guessing grows with entropy")


def sidechannel(axes):
    from cybersecuritykit.sidechannel.visualizers import plot_bit_margins, plot_key_rank, plot_tvla

    sc = csk.sidechannel
    ax1, ax2, ax3 = axes
    keys = csk.protocols.rsa_keygen(48, seed=3)
    device = sc.modexp_timing_device(keys.private, noise=1.0, seed=1)
    plot_bit_margins(
        sc.kocher_timing_attack(keys.public, device, messages=2000, seed=0),
        ax=ax1,
        title="Kocher (1996): timing margin per exponent bit",
    )

    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    traces = sc.aes_power_traces(key, 600, noise=1.0, seed=1)
    counts = [10, 20, 40, 80, 160, 320, 600]
    for attack, label in ((sc.cpa_attack, "CPA"), (sc.dpa_attack, "DPA")):
        ranks = [attack(traces.head(n), 0).rank(key[0]) for n in counts]
        plot_key_rank(counts, ranks, ax=ax2, label=label)
    ax2.set_title("DPA (1999) and CPA (2004) on simulated AES power")

    key = bytes(range(16))
    for masked, label in ((False, "unmasked"), (True, "masked")):
        fixed = sc.aes_power_traces(key, 2000, fixed=bytes(16), masked=masked, seed=1)
        varied = sc.aes_power_traces(key, 2000, masked=masked, seed=2)
        plot_tvla(sc.tvla(fixed, varied), ax=ax3, label=label)
    ax3.set_title("TVLA (2011): masking removes the first-order leak")


def malware(axes):
    from cybersecuritykit.malware.visualizers import (
        plot_epidemic_curves,
        plot_morris_load,
        plot_scan_redundancy,
    )

    mw = csk.malware
    ax1, ax2, ax3 = axes
    content = mw.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="content")
    address = mw.quarantine_worm(1.8, 2.0, 1.0, duration=30, strategy="address")
    plot_epidemic_curves(
        {"content filtering": content.infected, "address blacklisting": address.infected},
        times=content.times,
        ax=ax1,
        title="Moore (2003): containment with a two-hour reaction",
    )
    ax1.set_xlabel("hours")

    ps = [0.0, 1 / 14, 1 / 7, 1 / 3]
    plot_morris_load(
        [mw.morris_worm(200, steps=40, immortal_probability=p, seed=1) for p in ps], ax=ax2
    )
    ax2.set_title("Morris (1988): reinfection overloads hosts")

    plot_scan_redundancy(
        [
            mw.scanning_worm(2000, 2**20, 500, steps=60, strategy="random", seed=1),
            mw.scanning_worm(2000, 2**20, 500, steps=60, strategy="hit_list", hit_list=200, seed=1),
            mw.scanning_worm(2000, 2**20, 500, steps=60, strategy="permutation", seed=1),
        ],
        ax=ax3,
    )
    ax3.set_title("Staniford (2002): hit lists and permutation scanning")


def network(axes):
    from cybersecuritykit.network import visualizers

    net = csk.network
    ax1, ax2, ax3 = axes
    trace = net.merge_traffic(
        net.benign_traffic(5.0, 10.0, seed=1),
        net.syn_flood_traffic("203.0.113.10", start=1.0, duration=3.0, rate=60.0, seed=1),
    )
    visualizers.plot_traffic(trace, bin_width=0.5, ax=ax1)
    ax1.set_title("A simulated SYN flood against benign traffic")

    visualizers.plot_amplification_factors(ax=ax2)
    ax2.set_title("Rossow (2014): amplification by protocol")

    graph = net.random_as_graph(12, extra_links=6, seed=1)
    hijack = net.bgp_hijack(graph, victim=graph.asns[0], attacker=graph.asns[7], more_specific=True)
    visualizers.plot_as_graph(graph, hijack, ax=ax3)
    ax3.set_title("YouTube (2008): a more-specific BGP hijack")


def detection(axes):
    from cybersecuritykit.detection import visualizers

    det = csk.detection
    ax1, ax2, ax3 = axes
    curves = [det.binormal_roc(d, points=201) for d in (0.5, 1.0, 2.0, 3.0)]
    visualizers.plot_roc(curves, labels=["d'=0.5", "d'=1", "d'=2", "d'=3"], ax=ax1)
    ax1.set_title("ROC curves for separated score distributions")

    visualizers.plot_base_rate([2e-5, 1e-4, 1e-3], [10 ** (-k / 4) for k in range(4, 29)], ax=ax2)
    ax2.set_title("Axelsson (1999): the base-rate fallacy")

    normal = csk.network.benign_traffic(60.0, 10.0, seed=1)
    flood = csk.network.syn_flood_traffic(
        "203.0.113.10", start=30.0, duration=10.0, rate=50.0, seed=2
    )
    visualizers.plot_cusum(det.syn_fin_cusum(csk.network.merge_traffic(normal, flood)), ax=ax3)
    ax3.set_title("Wang et al. (2002): CUSUM spots a SYN flood")


def privacy(axes):
    from cybersecuritykit.privacy.visualizers import (
        plot_laplace_releases,
        plot_membership_scores,
        plot_randomized_response,
    )

    pv = csk.privacy
    ax1, ax2, ax3 = axes
    answers = [i % 4 == 0 for i in range(2000)]
    plot_randomized_response(
        [pv.randomized_response(answers, p, seed=1965) for p in [0.6, 0.7, 0.8, 0.9, 0.95]],
        ax=ax1,
    )
    ax1.set_title("Warner (1965): randomized response")

    plot_laplace_releases(pv.laplace_mechanism(42.0, 1.0, 0.5, seed=2006, samples=5000), ax=ax2)
    ax2.set_title("Dwork et al. (2006): the Laplace mechanism")

    members = pv.synthetic_records(200, seed=2017)
    outsiders = pv.synthetic_records(200, seed=2018)
    plot_membership_scores(
        pv.membership_inference(pv.train_histogram(members), members, outsiders, seed=1), ax=ax3
    )
    ax3.set_title("Shokri et al. (2017): membership inference")


def risk(axes):
    from cybersecuritykit.risk import visualizers

    ax1, ax2, ax3 = axes
    visualizers.plot_gordon_loeb(0.5, 1_000_000, 1e-5, ax=ax1)
    ax1.set_title("Gordon-Loeb (2002): how much to spend")

    fair = csk.risk.fair_simulation(
        threat_event_frequency=(1, 4, 12),
        vulnerability=(0.05, 0.2, 0.4),
        loss_magnitude=(10_000, 50_000, 1_000_000),
        years=10_000,
        seed=2026,
    )
    visualizers.plot_loss_exceedance(fair, ax=ax2)
    ax2.set_title("FAIR: a simulated loss exceedance curve")

    chain = csk.risk.kill_chain(
        {"delivery": 0.6, "exploitation": 0.3, "command and control": 0.5},
        attempts=5_000,
        seed=2026,
    )
    visualizers.plot_kill_chain(chain, ax=ax3)
    ax3.set_title("Hutchins et al. (2011): breaking the kill chain")


FIGURES = {
    "classical": classical,
    "symmetric": symmetric,
    "pqc": pqc,
    "protocols": protocols,
    "auth": auth,
    "access": access,
    "software": software,
    "sidechannel": sidechannel,
    "malware": malware,
    "network": network,
    "detection": detection,
    "privacy": privacy,
    "risk": risk,
}

if __name__ == "__main__":
    for name in sys.argv[1:] or FIGURES:
        fig, axes = plt.subplots(1, 3, figsize=SIZE, constrained_layout=True)
        FIGURES[name](axes)
        out = OUT_DIR / f"readme_{name}.png"
        fig.savefig(out, dpi=110)
        plt.close(fig)
        print(f"wrote {out}")
