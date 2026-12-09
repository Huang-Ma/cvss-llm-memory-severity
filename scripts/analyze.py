"""Pilot analysis: vendor vs NVD on the pool, and the pilot runs.

usage: python analyze.py pool.json pilot.json raw_dir summary.json
"""
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss31
from score_llms import MODELS, RUNS

BANDS = ["None", "Low", "Medium", "High", "Critical"]
M = cvss31.METRICS


def band(vec):
    return cvss31.severity(cvss31.base_score(vec))


def kappa(pairs):
    pairs = [(a, b) for a, b in pairs if a is not None and b is not None]
    n = len(pairs)
    if n == 0:
        return None
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return None if pe == 1 else round((po - pe) / (1 - pe), 3)


def compare(a_list, b_list):
    """a_list, b_list: parsed vectors (or None) for the same CVEs"""
    n = len(a_list)
    out = {"n": n}
    out["band"] = sum(1 for a, b in zip(a_list, b_list) if a and b and band(a) == band(b)) / n
    out["vector"] = sum(1 for a, b in zip(a_list, b_list) if a and b and a == b) / n
    for k in M:
        out[k] = sum(1 for a, b in zip(a_list, b_list) if a and b and a[k] == b[k]) / n
    out["kappa_band"] = kappa([(band(a) if a else None, band(b) if b else None) for a, b in zip(a_list, b_list)])
    for k in M:
        out["kappa_" + k] = kappa([(a[k] if a else None, b[k] if b else None) for a, b in zip(a_list, b_list)])
    diffs = [cvss31.base_score(a) - cvss31.base_score(b) for a, b in zip(a_list, b_list) if a and b]
    out["mean_diff"] = sum(diffs) / len(diffs) if diffs else None
    out["higher_band"] = sum(1 for a, b in zip(a_list, b_list) if a and b and BANDS.index(band(a)) > BANDS.index(band(b))) / n
    out["lower_band"] = sum(1 for a, b in zip(a_list, b_list) if a and b and BANDS.index(band(a)) < BANDS.index(band(b))) / n
    return out


def extract_vector(data):
    if "choices" not in data:
        return None, False
    text = data["choices"][0]["message"].get("content") or ""
    json_ok = False
    vec = None
    m = re.search(r"\{.*\}", text, re.S)
    if m:
        try:
            obj = json.loads(m.group(0))
            json_ok = isinstance(obj, dict) and "reasons" in obj
            vec = obj.get("vector") if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            pass
    parsed = cvss31.parse(vec) if vec else None
    if not parsed:
        vm = cvss31.VECTOR_RE.search(text.upper())
        parsed = cvss31.parse(vm.group(0)) if vm else None
    return parsed, json_ok


def mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def main(pool_path, pilot_path, raw_dir, out_path):
    full = json.load(open(pool_path, encoding="utf-8"))
    pool = [r for r in full if not r["batch_scored"]]
    kernel = [r for r in full if r["batch_scored"]]
    pilot = json.load(open(pilot_path, encoding="utf-8"))
    summary = {"full_pool": len(full), "kernel_batch": len(kernel)}

    # human baseline on the study pool, on the kernel batch, and on the pilot
    for name, recs in (("pool", pool), ("kernel", kernel), ("pilot", pilot)):
        v = [cvss31.parse(r["vendor"]) for r in recs]
        n = [cvss31.parse(r["nvd"]) for r in recs]
        summary["human_" + name] = compare(v, n)
        summary["human_" + name]["vendor_band_counts"] = Counter(band(x) for x in v)
        summary["human_" + name]["nvd_band_counts"] = Counter(band(x) for x in n)
    summary["pool_groups"] = Counter(r["group"] for r in pool)
    summary["pool_years"] = Counter(r["published"][:4] for r in pool)
    summary["pool_fix"] = sum(1 for r in pool if r["fix"])
    summary["pool_cisa"] = sum(1 for r in pool if r["cisa"])
    summary["pool_cnas"] = len(set(r["cna"] for r in pool))
    summary["pool_by_group_human"] = {}
    for g in sorted(set(r["group"] for r in pool)):
        recs = [r for r in pool if r["group"] == g]
        summary["pool_by_group_human"][g] = compare([cvss31.parse(r["vendor"]) for r in recs],
                                                    [cvss31.parse(r["nvd"]) for r in recs])
    # per-metric disagreement direction (vendor value vs NVD value) on the pool
    direction = {k: Counter() for k in M}
    for r in pool:
        a, b = cvss31.parse(r["vendor"]), cvss31.parse(r["nvd"])
        for k in M:
            if a[k] != b[k]:
                direction[k][f"{a[k]}>{b[k]}"] += 1
    summary["human_pool_disagreements"] = {k: dict(c.most_common(4)) for k, c in direction.items()}

    # LLM runs
    ids = [r["id"] for r in pilot]
    vend = {r["id"]: cvss31.parse(r["vendor"]) for r in pilot}
    nvd = {r["id"]: cvss31.parse(r["nvd"]) for r in pilot}
    serious = {i for i in ids if band(vend[i]) in ("High", "Critical") and band(nvd[i]) in ("High", "Critical")}
    summary["pilot_serious_by_both"] = len(serious)
    runs = defaultdict(dict)  # (model, kind) -> {(id, run): (vec, json_ok, cost, secs, out_tokens)}
    for model in MODELS:
        for path in glob.glob(os.path.join(raw_dir, model.replace("/", "__"), "*.json")):
            data = json.load(open(path, encoding="utf-8"))
            job = data["_job"]
            vec, json_ok = extract_vector(data)
            u = data.get("usage", {}) or {}
            runs[(model, job["kind"])][(job["id"], job["run"])] = (
                vec, json_ok, u.get("cost") or 0.0, data.get("_seconds"), u.get("completion_tokens"))

    models_out = {}
    for (model, kind), res in sorted(runs.items()):
        per_run = []
        for run in range(1, RUNS + 1):
            mv = [res.get((i, run), (None,))[0] for i in ids]
            c_nvd = compare(mv, [nvd[i] for i in ids])
            c_vendor = compare(mv, [vend[i] for i in ids])
            under = sum(1 for i, v in zip(ids, mv) if i in serious and (v is None or band(v) in ("None", "Low", "Medium")))
            per_run.append((c_nvd, c_vendor, under))
        agg = {"expected_calls": len(ids) * RUNS, "returned": len(res)}
        agg["valid"] = sum(1 for v in res.values() if v[0]) / (len(ids) * RUNS)
        agg["json_ok"] = sum(1 for v in res.values() if v[1]) / (len(ids) * RUNS)
        for ref, idx in (("nvd", 0), ("vendor", 1)):
            for key in ["band", "vector", "mean_diff", "higher_band", "lower_band", "kappa_band"] + M:
                agg[f"{ref}_{key}"] = mean([pr[idx][key] for pr in per_run])
        agg["under_serious"] = mean([pr[2] for pr in per_run])
        # agreement with at least one of the two human vectors, per metric and for the band
        either = []
        for run in range(1, RUNS + 1):
            mv = [res.get((i, run), (None,))[0] for i in ids]
            either.append(sum(1 for i, v in zip(ids, mv) if v and band(v) in (band(vend[i]), band(nvd[i]))) / len(ids))
        agg["band_matches_either"] = mean(either)
        # stability across the three runs
        same_vec = same_band = 0
        metric_stable = Counter()
        for i in ids:
            vs = [res.get((i, r), (None,))[0] for r in range(1, RUNS + 1)]
            if all(vs):
                if all(v == vs[0] for v in vs):
                    same_vec += 1
                if len({band(v) for v in vs}) == 1:
                    same_band += 1
                for k in M:
                    if len({v[k] for v in vs}) == 1:
                        metric_stable[k] += 1
        agg["stable_vector"] = same_vec / len(ids)
        agg["stable_band"] = same_band / len(ids)
        agg["stable_metric"] = {k: metric_stable[k] / len(ids) for k in M}
        agg["cost_total"] = sum(v[2] for v in res.values())
        agg["seconds_mean"] = mean([v[3] for v in res.values()])
        agg["out_tokens_mean"] = mean([v[4] for v in res.values()])
        models_out[f"{model}|{kind}"] = agg
    summary["models"] = models_out
    summary["cost_total"] = sum(a["cost_total"] for a in models_out.values())

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, default=lambda o: dict(o))

    # short printout
    def pct(x):
        return "  -  " if x is None else f"{100 * x:5.1f}"
    for name in ("human_pool", "human_kernel", "human_pilot"):
        h = summary[name]
        print(f"{name}: n={h['n']} band {pct(h['band'])} vector {pct(h['vector'])} "
              + " ".join(f"{k} {pct(h[k])}" for k in M) + f" mean diff {h['mean_diff']:+.2f} "
              f"kappa band {h['kappa_band']} vendor higher {pct(h['higher_band'])} lower {pct(h['lower_band'])}")
    print("pilot CVEs rated High/Critical by both:", summary["pilot_serious_by_both"])
    print(f"{'model|prompt':42s} valid  json  bandN vecN  AV   AC   PR   UI   S    C    I    A   diffN  hiN  loN  under bandV vecV  either stabV stabB  cost")
    for k, a in models_out.items():
        print(f"{k:42s} {pct(a['valid'])} {pct(a['json_ok'])} {pct(a['nvd_band'])} {pct(a['nvd_vector'])} "
              + " ".join(f"{100 * a['nvd_' + m]:4.0f}" for m in M)
              + f" {a['nvd_mean_diff']:+.2f} {pct(a['nvd_higher_band'])} {pct(a['nvd_lower_band'])} {a['under_serious']:4.1f}"
              f" {pct(a['vendor_band'])} {pct(a['vendor_vector'])} {pct(a['band_matches_either'])}"
              f" {pct(a['stable_vector'])} {pct(a['stable_band'])} ${a['cost_total']:.3f}")
    print(f"total cost ${summary['cost_total']:.3f}")


if __name__ == "__main__":
    main(*sys.argv[1:5])
