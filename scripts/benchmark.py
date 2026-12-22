"""Benchmark: primitive timings, per-party computation, operation counts and
communication cost, compared with Tables 4-7 of Huang (2024).

Usage:  python scripts/benchmark.py [--runs 200]
Writes: results/benchmark.json, results/benchmark.md, results/fig_*.png
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import cryptography  # noqa: E402

from tfake import ENHANCED, ORIGINAL, Clock, Gateway, User  # noqa: E402
from tfake import fuzzy  # noqa: E402
from tfake.primitives import OPS, Scalar, h  # noqa: E402

OUT = os.path.join(os.path.dirname(__file__), "..", "results")

# Paper, Table 4 (ms). Note: the paper lists TFE and Tecm with the same value 1.989.
PAPER_T = {"TFE": 1.989, "Tecm": 1.989, "Th": 0.0026}
# Paper, Table 5 (proposed scheme), operation counts per party
PAPER_OPS = {"Ui": {"Tecm": 5, "Th": 22, "TFE": 1},
             "GWN": {"Tecm": 4, "Th": 18},
             "Sj": {"Tecm": 3, "Th": 8}}
# Paper, Table 6 (bits) and Table 7 (proposed scheme, total)
PAPER_LEN = {"LECC": 160, "Lh": 160, "LT": 32}
PAPER_TOTAL_BITS = 6 * 160 + 16 * 160 + 4 * 32


def timeit(fn, n):
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        xs.append((time.perf_counter() - t) * 1000)
    return statistics.mean(xs), statistics.stdev(xs)


def micro(n):
    OPS.enabled = False
    a, b = Scalar.random(), Scalar.random()
    B = b.times_P()
    w = fuzzy.new_template()
    _, beta = fuzzy.gen(w)
    res = {
        "Th (SHA-256)": timeit(lambda: h(b"x" * 32, b"y" * 32, b"z" * 32), n * 50),
        "Tecm r.P (keygen)": timeit(lambda: Scalar.random().times_P(), n),
        "Tecm r.Q (ECDH)": timeit(lambda: a.times(B), n),
        "TFE Gen": timeit(lambda: fuzzy.gen(w), n),
        "TFE Rep": timeit(lambda: fuzzy.rep(w, beta), n),
    }
    OPS.enabled = True
    return {k: {"mean_ms": m, "sd_ms": s} for k, (m, s) in res.items()}


def protocol_run(variant, runs):
    clock = Clock()
    gw = Gateway(clock, variant)
    s = gw.register_sensor("S1")
    u = User("alice", "pw", fuzzy.new_template(), clock, variant)
    u.register(gw)
    t = {"Ui": [], "GWN": [], "Sj": []}
    sizes = None
    OPS.reset()
    for _ in range(runs):
        p = time.perf_counter
        t0 = p(); m1, us = u.a1(); t1 = p()
        m2, gs = gw.a2(m1, s.SID); t2 = p()
        m3 = s.a3(m2); t3 = p()
        m4 = gw.a4(gs, m3); t4 = p()
        sk = u.a5(us, m4); t5 = p()
        assert sk == s.last_session_key
        t["Ui"].append((t1 - t0 + t5 - t4) * 1000)
        t["GWN"].append((t2 - t1 + t4 - t3) * 1000)
        t["Sj"].append((t3 - t2) * 1000)
        clock.advance(10)
        sizes = {"M1": m1.size_bytes(), "M2": m2.size_bytes(),
                 "M3": m3.size_bytes(), "M4": m4.size_bytes()}
    counts = {a: {k: v / runs for k, v in c.items()}
              for a, c in OPS.snapshot().items() if a in t}
    return ({a: {"mean_ms": statistics.mean(v), "sd_ms": statistics.stdev(v)}
             for a, v in t.items()}, counts, sizes)


def paper_sizes_bits():
    E, H, T = PAPER_LEN["LECC"], PAPER_LEN["Lh"], PAPER_LEN["LT"]
    # field composition of each message, valued with the paper's Table 6 lengths
    return {"M1": E + 3 * H + T,          # Ru, D2, D3, TID, T1
            "M2": 2 * E + 4 * H + T,      # Ru, Rg, D4..D7, T2
            "M3": E + 2 * H + T,          # Rs, D9, D10, T3
            "M4": E + 6 * H + T}          # Rs, e', D10..D14, T4


def figures(res):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
    C1, C2, C3 = "#257de0", "#f47230", "#00b894"
    plt.rcParams.update({"font.size": 11, "axes.edgecolor": AXIS, "axes.labelcolor": INK2,
                         "xtick.color": INK2, "ytick.color": INK2, "text.color": INK})

    def bars(ax, groups, series, ylabel, title):
        n = len(series)
        w = 0.8 / n
        for i, (label, vals, color) in enumerate(series):
            xs = [g + (i - (n - 1) / 2) * w for g in range(len(groups))]
            bs = ax.bar(xs, vals, w * 0.92, color=color, label=label, zorder=3)
            for b, v in zip(bs, vals):
                ax.text(b.get_x() + b.get_width() / 2, b.get_height(), f"{v:.2f}" if v < 100 else f"{v:.0f}",
                        ha="center", va="bottom", fontsize=9, color=INK2)
        ax.set_xticks(range(len(groups)), groups)
        ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left", fontsize=12, color=INK)
        ax.grid(axis="y", color=GRID, zorder=0)
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
        top = max(max(v for _l, v, _c in [(l, max(vs), c) for l, vs, c in series]), 1)
        ax.set_ylim(0, top * 1.28)
        ax.legend(frameon=False, loc="upper left", ncol=n)

    parties = ["Ui", "GWN", "Sj"]

    def est(ops):
        return sum(PAPER_T[k] * c for k, c in ops.items())
    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=160)
    bars(ax, ["User Ui", "Gateway GWN", "Sensor Sj"], [
        ("Paper operation counts (Table 5)", [est(PAPER_OPS[a]) for a in parties], C1),
        ("Our implementation's counts", [est(res["original"]["ops"][a]) for a in parties], C2),
    ], "Estimated time (ms, Table 4 unit costs)", "Computation cost per party, same unit costs")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig_computation.png"))
    plt.close(fig)

    msgs = ["M1", "M2", "M3", "M4"]
    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=160)
    bars(ax, ["M1  U→GWN", "M2  GWN→S", "M3  S→GWN", "M4  GWN→U"], [
        ("Paper lengths (Table 6)", [res["paper_sizes_bits"][m] for m in msgs], C1),
        ("Ours (P-256, SHA-256)", [res["original"]["sizes_bytes"][m] * 8 for m in msgs], C2),
    ], "Message size (bits)", "Communication cost per message")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig_communication.png"))
    plt.close(fig)


def write_md(res):
    L = []
    env = res["env"]
    L.append("# Benchmark results\n")
    L.append(f"Environment: Python {env['python']}, cryptography {env['cryptography']}, "
             f"{env['machine']} / {env['system']}; {env['runs']} sessions per variant.\n")
    L.append("## Primitive timings (ms)\n")
    L.append("| Operation | Ours mean | Ours SD | Paper Table 4 |")
    L.append("|---|---|---|---|")
    pmap = {"Th (SHA-256)": PAPER_T["Th"], "Tecm r.P (keygen)": PAPER_T["Tecm"],
            "Tecm r.Q (ECDH)": PAPER_T["Tecm"], "TFE Gen": PAPER_T["TFE"], "TFE Rep": PAPER_T["TFE"]}
    for k, v in res["micro"].items():
        L.append(f"| {k} | {v['mean_ms']:.4f} | {v['sd_ms']:.4f} | {pmap[k]} |")
    L.append("\n## Operation counts per session\n")
    L.append("| Party | Paper Table 5 | Ours original | Ours enhanced |")
    L.append("|---|---|---|---|")

    def fmt(d):
        return " + ".join(f"{d[k]:g}{k}" for k in ("Tecm", "Th", "TFE") if d.get(k))
    for a in ("Ui", "GWN", "Sj"):
        L.append(f"| {a} | {fmt(PAPER_OPS[a])} | {fmt(res['original']['ops'][a])} | "
                 f"{fmt(res['enhanced']['ops'][a])} |")
    L.append("\n## Measured computation time per session (ms, mean ± SD)\n")
    L.append("| Party | Paper estimate | Ours original | Ours enhanced |")
    L.append("|---|---|---|---|")
    for a in ("Ui", "GWN", "Sj"):
        est = sum(PAPER_T[k] * c for k, c in PAPER_OPS[a].items())
        o, e = res["original"]["time"][a], res["enhanced"]["time"][a]
        L.append(f"| {a} | {est:.3f} | {o['mean_ms']:.3f} ± {o['sd_ms']:.3f} | "
                 f"{e['mean_ms']:.3f} ± {e['sd_ms']:.3f} |")
    L.append("\n## Communication cost (bits)\n")
    L.append("| Message | Fields | Paper lengths (Table 6) | Ours (P-256 compressed 264, SHA-256 256, T 64) |")
    L.append("|---|---|---|---|")
    fieldsd = {"M1": "Ru, D2, D3, TID, T1", "M2": "Ru, Rg, D4, D5, D6, D7, T2",
               "M3": "Rs, D9, D10, T3", "M4": "Rs, e', D10, D11, D12, D13, D14, T4"}
    for m in ("M1", "M2", "M3", "M4"):
        L.append(f"| {m} | {fieldsd[m]} | {res['paper_sizes_bits'][m]} | "
                 f"{res['original']['sizes_bytes'][m] * 8} |")
    tot_p = sum(res["paper_sizes_bits"].values())
    tot_o = sum(res["original"]["sizes_bytes"].values()) * 8
    L.append(f"| **Total** | | **{tot_p}** (paper Table 7 states {PAPER_TOTAL_BITS}) | **{tot_o}** |")
    with open(os.path.join(OUT, "benchmark.md"), "w") as f:
        f.write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=200)
    args = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    res = {"env": {"python": platform.python_version(), "cryptography": cryptography.__version__,
                   "machine": platform.machine(), "system": platform.system(), "runs": args.runs}}
    res["micro"] = micro(args.runs)
    for v in (ORIGINAL, ENHANCED):
        protocol_run(v, 10)  # warm-up
        t, ops, sizes = protocol_run(v, args.runs)
        res[v.name] = {"time": t, "ops": ops, "sizes_bytes": sizes}
    res["paper_sizes_bits"] = paper_sizes_bits()
    with open(os.path.join(OUT, "benchmark.json"), "w") as f:
        json.dump(res, f, indent=2)
    write_md(res)
    figures(res)
    print(open(os.path.join(OUT, "benchmark.md")).read())


if __name__ == "__main__":
    main()
