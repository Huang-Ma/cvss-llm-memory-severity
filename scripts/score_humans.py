"""Score the four hand-scoring sheets against the key.

usage: python score_humans.py key.json key_sha256.txt sheets_dir out.json

Checks the key's SHA-256 first. Bootstrap intervals over the 20 cases (10,000 resamples).
"""
import glob
import hashlib
import itertools
import json
import os
import random
import sys
from collections import Counter

from openpyxl import load_workbook

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss31
from analyze import BANDS, band, compare, kappa

M = cvss31.METRICS
BOOT, SEED = 10000, 6614
FIRST_ROW = 4  # H01 is on row 4 of the Scores tab, row 3 is the format example


def load_sheet(path, codes):
    ws = load_workbook(path, data_only=True)["Scores"]
    out = {}
    for row in range(FIRST_ROW, FIRST_ROW + len(codes)):
        code = ws.cell(row=row, column=1).value
        vals = [str(ws.cell(row=row, column=j).value or "").strip().upper() for j in range(3, 11)]
        vec = cvss31.parse("CVSS:3.1/" + "/".join(f"{k}:{v}" for k, v in zip(M, vals)))
        if vec is None:
            sys.exit(f"{path}: {code} has an incomplete or invalid vector {vals}")
        out[code] = vec
    if sorted(out) != sorted(codes):
        sys.exit(f"{path}: the codes don't match the key")
    return out


def pair_stats(va, vb, ba, bb, idx):
    n = len(idx)
    s = {"band": sum(ba[i] == bb[i] for i in idx) / n,
         "vector": sum(va[i] == vb[i] for i in idx) / n,
         "kappa_band": kappa([(ba[i], bb[i]) for i in idx])}
    for k in M:
        s[k] = sum(va[i][k] == vb[i][k] for i in idx) / n
        s["kappa_" + k] = kappa([(va[i][k], vb[i][k]) for i in idx])
    return s


def mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def main(key_path, sha_path, sheets_dir, out_path):
    blob = open(key_path, "rb").read()
    recorded = open(sha_path, encoding="utf-8").read().split()[0]
    digest = hashlib.sha256(blob).hexdigest()
    if digest != recorded:
        sys.exit(f"key hash {digest} does not match the recorded {recorded}")
    key = json.loads(blob.decode("utf-8"))
    codes = [r["code"] for r in key]

    sheets = sorted(glob.glob(os.path.join(sheets_dir, "scoring_sheet_*.xlsx")))
    raters = {os.path.basename(p)[len("scoring_sheet_"):-5].replace("_", " "): load_sheet(p, codes)
              for p in sheets}
    names = list(raters)

    # vectors, bands and scores per source, in key order
    vec = {"vendor": [cvss31.parse(r["vendor"]) for r in key], "nvd": [cvss31.parse(r["nvd"]) for r in key]}
    for name in names:
        vec[name] = [raters[name][c] for c in codes]
    bnd = {s: [band(v) for v in vs] for s, vs in vec.items()}
    scr = {s: [cvss31.base_score(v) for v in vs] for s, vs in vec.items()}
    pairs = list(itertools.combinations(names, 2))

    summary = {"key_sha256": digest, "n_cases": len(key), "raters": names,
               "groups": dict(Counter(r["group"] for r in key))}
    summary["vendor_vs_nvd"] = compare(vec["vendor"], vec["nvd"])
    summary["rater_vs_nvd"] = {n: compare(vec[n], vec["nvd"]) for n in names}
    summary["rater_vs_vendor"] = {n: compare(vec[n], vec["vendor"]) for n in names}
    summary["rater_pairs"] = {f"{a} | {b}": compare(vec[a], vec[b]) for a, b in pairs}
    keys = ["band", "vector", "kappa_band", "mean_diff", "higher_band", "lower_band"] + M + ["kappa_" + k for k in M]
    summary["mean_rater_vs_nvd"] = {k: mean([summary["rater_vs_nvd"][n][k] for n in names]) for k in keys}
    summary["mean_rater_vs_vendor"] = {k: mean([summary["rater_vs_vendor"][n][k] for n in names]) for k in keys}
    summary["mean_rater_pair"] = {k: mean([summary["rater_pairs"][f"{a} | {b}"][k] for a, b in pairs])
                                  for k in keys if k not in ("mean_diff", "higher_band", "lower_band")}
    summary["band_matches_either"] = {
        n: sum(bnd[n][i] in (bnd["vendor"][i], bnd["nvd"][i]) for i in range(len(key))) / len(key) for n in names}

    # bootstrap over the cases
    rng = random.Random(SEED)
    stats = ["band", "vector", "kappa_band"] + M
    draws = {g: {k: [] for k in stats} for g in ("vendor_vs_nvd", "mean_rater_vs_nvd", "mean_rater_vs_vendor",
                                                  "mean_rater_pair")}
    n = len(key)
    for _ in range(BOOT):
        idx = [rng.randrange(n) for _ in range(n)]
        groups = {
            "vendor_vs_nvd": [pair_stats(vec["vendor"], vec["nvd"], bnd["vendor"], bnd["nvd"], idx)],
            "mean_rater_vs_nvd": [pair_stats(vec[r], vec["nvd"], bnd[r], bnd["nvd"], idx) for r in names],
            "mean_rater_vs_vendor": [pair_stats(vec[r], vec["vendor"], bnd[r], bnd["vendor"], idx) for r in names],
            "mean_rater_pair": [pair_stats(vec[a], vec[b], bnd[a], bnd[b], idx) for a, b in pairs],
        }
        for g, lst in groups.items():
            for k in stats:
                draws[g][k].append(mean([s[k] for s in lst]))
    ci = {}
    for g, d in draws.items():
        ci[g] = {}
        for k, xs in d.items():
            ok = sorted(x for x in xs if x is not None)
            ci[g][k] = {"low": ok[int(0.025 * len(ok))], "high": ok[int(0.975 * len(ok)) - 1],
                        "undefined_draws": len(xs) - len(ok)} if ok else None
    summary["ci95"] = ci

    # per-case table and disagreement patterns
    cases = []
    for i, r in enumerate(key):
        hb = [bnd[nm][i] for nm in names]
        cases.append({
            "code": r["code"], "id": r["id"], "group": r["group"],
            "vendor": cvss31.to_string(vec["vendor"][i]), "vendor_score": scr["vendor"][i], "vendor_band": bnd["vendor"][i],
            "nvd": cvss31.to_string(vec["nvd"][i]), "nvd_score": scr["nvd"][i], "nvd_band": bnd["nvd"][i],
            "raters": {nm: {"vector": cvss31.to_string(vec[nm][i]), "score": scr[nm][i], "band": bnd[nm][i]}
                       for nm in names},
            "rater_bands_distinct": len(set(hb)),
            "rater_vectors_distinct": len({cvss31.to_string(vec[nm][i]) for nm in names}),
            "raters_matching_nvd_band": sum(b == bnd["nvd"][i] for b in hb),
        })
    summary["cases"] = cases
    summary["all_raters_same_band"] = sum(c["rater_bands_distinct"] == 1 for c in cases)
    summary["all_raters_same_vector"] = sum(c["rater_vectors_distinct"] == 1 for c in cases)
    direction = {k: Counter() for k in M}
    for nm in names:
        for i in range(n):
            for k in M:
                if vec[nm][i][k] != vec["nvd"][i][k]:
                    direction[k][f"{vec[nm][i][k]}>{vec['nvd'][i][k]}"] += 1
    summary["rater_vs_nvd_disagreements"] = {k: dict(c.most_common()) for k, c in direction.items()}
    serious = [i for i in range(n) if bnd["vendor"][i] in ("High", "Critical") and bnd["nvd"][i] in ("High", "Critical")]
    summary["serious_by_both"] = [key[i]["code"] for i in serious]
    summary["serious_rated_medium_or_lower"] = {
        nm: [key[i]["code"] for i in serious if BANDS.index(bnd[nm][i]) <= BANDS.index("Medium")] for nm in names}
    summary["mean_score"] = {s: mean(v) for s, v in scr.items()}
    summary["band_counts"] = {s: dict(Counter(v)) for s, v in bnd.items()}

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)

    # short printout
    def pct(x):
        return "  -  " if x is None else f"{100 * x:5.1f}"

    def row(label, s):
        return (f"{label:34s} band {pct(s['band'])} vector {pct(s['vector'])} kappa band "
                f"{'-' if s['kappa_band'] is None else format(s['kappa_band'], '.2f'):>5} | "
                + " ".join(f"{k} {pct(s[k])}" for k in M))
    print("key sha256", digest, "| raters", names)
    print(row("vendor vs NVD", summary["vendor_vs_nvd"]))
    for nm in names:
        print(row(f"{nm} vs NVD", summary["rater_vs_nvd"][nm]))
    for nm in names:
        print(row(f"{nm} vs vendor", summary["rater_vs_vendor"][nm]))
    for a, b in pairs:
        print(row(f"{a.split()[0]} vs {b.split()[0]}", summary["rater_pairs"][f"{a} | {b}"]))
    print(row("MEAN rater vs NVD", summary["mean_rater_vs_nvd"]))
    print(row("MEAN rater vs vendor", summary["mean_rater_vs_vendor"]))
    print(row("MEAN rater pair", summary["mean_rater_pair"]))
    for g in ci:
        print(f"CI95 {g:22s} band {pct(ci[g]['band']['low'])}-{pct(ci[g]['band']['high'])}"
              f"  vector {pct(ci[g]['vector']['low'])}-{pct(ci[g]['vector']['high'])}"
              f"  kappa band {ci[g]['kappa_band']['low']:.2f} to {ci[g]['kappa_band']['high']:.2f}")
    print("mean diff from NVD:", {nm.split()[0]: round(summary['rater_vs_nvd'][nm]['mean_diff'], 2) for nm in names},
          "| vendor", round(summary["vendor_vs_nvd"]["mean_diff"], 2))
    print("band above / below NVD:", {nm.split()[0]: (pct(summary['rater_vs_nvd'][nm]['higher_band']).strip(),
                                                      pct(summary['rater_vs_nvd'][nm]['lower_band']).strip())
                                      for nm in names})
    print("band matches vendor or NVD:", {nm.split()[0]: pct(v).strip() for nm, v in summary["band_matches_either"].items()})
    print("all four same band:", summary["all_raters_same_band"], "| same vector:", summary["all_raters_same_vector"])
    print("serious by both:", summary["serious_by_both"])
    print("serious rated Medium or lower:", summary["serious_rated_medium_or_lower"])
    print("mean score:", {s.split()[0]: round(v, 2) for s, v in summary["mean_score"].items()})
    print("rater vs NVD disagreement directions:", summary["rater_vs_nvd_disagreements"])
    print(f"{'code':4s} {'group':22s} {'vendor':8s} {'nvd':8s} " + " ".join(f"{nm.split()[0][:8]:8s}" for nm in names))
    for c in cases:
        print(f"{c['code']:4s} {c['group'][:22]:22s} {c['vendor_band'][:4]} {c['vendor_score']:<3} "
              f"{c['nvd_band'][:4]} {c['nvd_score']:<3} "
              + " ".join(f"{c['raters'][nm]['band'][:4]} {c['raters'][nm]['score']:<3}" for nm in names))


if __name__ == "__main__":
    main(*sys.argv[1:5])
