"""Analysis of the final run on the 200-CVE sample.

usage: python final_analyze.py pool.json sample.json fix_index.json fix_dir raw_dir key.json sheets_dir out.json

A model's agreement is the average over its three runs. Intervals are 95% bootstrap intervals
over CVEs (fixed seed). Majority vector: per metric the value that at least two runs chose,
and the middle value when all three differ.
"""
import glob
import itertools
import json
import os
import re
import sys
import warnings
from collections import Counter, defaultdict

import numpy as np
from scipy import stats as sps

warnings.simplefilter("ignore", category=RuntimeWarning)  # nanmean of CVEs that are not in a subset

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss31
from analyze import BANDS, band, extract_vector, kappa
from final_run import MODELS, RUNS
from score_humans import load_sheet
from score_llms import PATCH_CHARS

M = cvss31.METRICS
SEV = {"AV": "PLAN", "AC": "HL", "PR": "HLN", "UI": "RN", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"}  # low to high
B, B_KAPPA, SEED = 10000, 2000, 6614
SERIOUS = ("High", "Critical")
LOW = ("None", "Low", "Medium")


def bidx(b):
    return BANDS.index(b)


def majority(vecs):
    vs = [v for v in vecs if v]
    if not vs:
        return None
    out = {}
    for k in M:
        vals = sorted(SEV[k].index(v[k]) for v in vs)
        out[k] = SEV[k][vals[1] if len(vals) >= 2 else vals[0]]
    return out


def ci(values, rng, weights=None):
    """percentile bootstrap interval for the mean of per-CVE values (nan skipped)"""
    x = np.asarray(values, dtype=float)
    n = len(x)
    if n == 0:
        return None
    step = max(1, 2_000_000 // n)
    draws = np.concatenate([np.nanmean(x[rng.integers(0, n, size=(min(step, B - i), n))], axis=1)
                            for i in range(0, B, step)])
    return [float(np.nanpercentile(draws, 2.5)), float(np.nanpercentile(draws, 97.5))]


def stat(values, rng):
    x = np.asarray(values, dtype=float)
    return {"mean": float(np.nanmean(x)) if len(x) else None, "ci": ci(x, rng), "n": int(len(x))}


def kappa_ci(pairs_per_run, rng):
    """mean kappa over runs with a bootstrap interval. pairs_per_run: list of lists of (a, b) per CVE"""
    n = len(pairs_per_run[0])
    point = np.mean([k for k in (kappa(p) for p in pairs_per_run) if k is not None])
    draws = []
    for _ in range(B_KAPPA):
        idx = rng.integers(0, n, size=n)
        ks = [kappa([p[i] for i in idx]) for p in pairs_per_run]
        ks = [k for k in ks if k is not None]
        if ks:
            draws.append(np.mean(ks))
    return {"mean": float(point), "ci": [float(np.percentile(draws, 2.5)), float(np.percentile(draws, 97.5))]}


def reasons_of(data):
    try:
        text = data["choices"][0]["message"].get("content") or ""
        m = re.search(r"\{.*\}", text, re.S)
        obj = json.loads(m.group(0)) if m else {}
        r = obj.get("reasons") if isinstance(obj, dict) else None
        return r if isinstance(r, dict) else {}
    except (KeyError, IndexError, json.JSONDecodeError, AttributeError):
        return {}


def load_runs(raw_dir):
    runs = defaultdict(lambda: defaultdict(dict))
    for model in MODELS:
        for path in glob.glob(os.path.join(raw_dir, model.replace("/", "__"), "*.json")):
            d = json.load(open(path, encoding="utf-8"))
            job = d["_job"]
            final = d["retry"] if d["retry"] is not None else d["first"]
            vec, json_ok = extract_vector(final)
            usage = [(x or {}).get("usage") or {} for x in (d["first"], d["retry"])]
            ch = (final.get("choices") or [{}])[0]
            first_text = ((d["first"].get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            runs[(model, job["kind"])][job["id"]][job["run"]] = {
                "vec": vec, "json_ok": json_ok, "reask": d["retry"] is not None,
                "first_empty": d["retry"] is not None and not first_text.strip(),
                "first_finish": (d["first"].get("choices") or [{}])[0].get("finish_reason"),
                "cost": sum(u.get("cost") or 0.0 for u in usage),
                "seconds": d["first"].get("_seconds"), "out_tokens": usage[0].get("completion_tokens"),
                "finish": ch.get("finish_reason"), "reasons": reasons_of(final),
            }
    return runs


def evaluate(res, ids, ref):
    """per-CVE values for one model and prompt. res: {id: {run: rec}}, ref: per-id reference data"""
    out = defaultdict(list)
    for cid in ids:
        r = ref[cid]
        vs = [(res.get(cid, {}).get(run) or {}).get("vec") for run in range(1, RUNS + 1)]
        bs = [band(v) if v else None for v in vs]
        ss = [cvss31.base_score(v) if v else None for v in vs]
        out["valid"].append(np.mean([v is not None for v in vs]))
        out["band_nvd"].append(np.mean([b == r["nvd_band"] for b in bs]))
        out["vec_nvd"].append(np.mean([v == r["nvd"] for v in vs]))
        out["band_vendor"].append(np.mean([b == r["vendor_band"] for b in bs]))
        out["vec_vendor"].append(np.mean([v == r["vendor"] for v in vs]))
        out["either"].append(np.mean([b in (r["nvd_band"], r["vendor_band"]) for b in bs]))
        out["above_nvd"].append(np.mean([b is not None and bidx(b) > bidx(r["nvd_band"]) for b in bs]))
        out["below_nvd"].append(np.mean([b is not None and bidx(b) < bidx(r["nvd_band"]) for b in bs]))
        valid_scores = [s for s in ss if s is not None]
        out["diff_nvd"].append(np.mean(valid_scores) - r["nvd_score"] if valid_scores else np.nan)
        out["mean_score"].append(np.mean(valid_scores) if valid_scores else np.nan)
        for k in M:
            out["m_" + k].append(np.mean([v is not None and v[k] == r["nvd"][k] for v in vs]))
        out["stable_vec"].append(float(all(vs) and all(v == vs[0] for v in vs)))
        out["stable_band"].append(float(all(bs) and len(set(bs)) == 1))
        out["distinct_vectors"].append(len({cvss31.to_string(v) for v in vs if v}))
        ok = [v for v in vs if v]
        out["n_valid"].append(len(ok))
        out["two_valid_tie"].append(float(len(ok) == 2 and ok[0] != ok[1]))
        out["three_way_metric"].append(float(all(vs) and any(len({v[k] for v in vs}) == 3 for k in M)))
        mj = majority(vs)
        mb = band(mj) if mj else None
        out["maj_band_nvd"].append(float(mb == r["nvd_band"]))
        out["maj_vec_nvd"].append(float(mj == r["nvd"]))
        out["maj_band_vendor"].append(float(mb == r["vendor_band"]))
        out["maj_either"].append(float(mb in (r["nvd_band"], r["vendor_band"])))
        out["maj_above_nvd"].append(float(mb is not None and bidx(mb) > bidx(r["nvd_band"])))
        out["maj_below_nvd"].append(float(mb is not None and bidx(mb) < bidx(r["nvd_band"])))
        out["maj_score"].append(cvss31.base_score(mj) if mj else np.nan)
        out["maj_in_runs"].append(float(mj is not None and any(v == mj for v in vs)))
        out["under"].append(np.mean([b is None or b in LOW for b in bs]) if r["serious"] else np.nan)
        out["maj_under"].append(float(mb is None or mb in LOW) if r["serious"] else np.nan)
        out["_bands"].append(bs)
        out["_maj"].append(mj)
    return out


def summarize(ev, rng, ref, ids):
    keys = ["valid", "band_nvd", "vec_nvd", "band_vendor", "vec_vendor", "either", "above_nvd", "below_nvd", "diff_nvd",
            "stable_vec", "stable_band", "three_way_metric", "maj_band_nvd", "maj_vec_nvd", "maj_band_vendor",
            "maj_either", "maj_above_nvd", "maj_below_nvd", "maj_in_runs", "under", "maj_under"] + ["m_" + k for k in M]
    s = {k: stat(ev[k], rng) for k in keys}
    s["n"] = len(ids)
    s["kappa_band_nvd"] = kappa_ci([[(ev["_bands"][i][run], ref[c]["nvd_band"]) for i, c in enumerate(ids)]
                                    for run in range(RUNS)], rng)
    s["maj_kappa_band_nvd"] = kappa([(band(m) if m else None, ref[c]["nvd_band"]) for m, c in zip(ev["_maj"], ids)])
    nvd_scores = [ref[c]["nvd_score"] for c in ids]
    ok = [i for i, x in enumerate(ev["mean_score"]) if not np.isnan(x)]
    s["spearman_nvd"] = float(sps.spearmanr([ev["mean_score"][i] for i in ok], [nvd_scores[i] for i in ok])[0])
    ok = [i for i, x in enumerate(ev["maj_score"]) if not np.isnan(x)]
    s["maj_spearman_nvd"] = float(sps.spearmanr([ev["maj_score"][i] for i in ok], [nvd_scores[i] for i in ok])[0])
    s["distinct_vectors"] = dict(Counter(ev["distinct_vectors"]))
    s["n_valid"] = dict(Counter(ev["n_valid"]))
    s["two_valid_tie"] = int(sum(ev["two_valid_tie"]))
    return s


def human_side(ids, ref, rng):
    """vendor vs NVD on a CVE set, same shape as a model summary"""
    out = {"n": len(ids)}
    v = {"band_nvd": [float(ref[c]["vendor_band"] == ref[c]["nvd_band"]) for c in ids],
         "vec_nvd": [float(ref[c]["vendor"] == ref[c]["nvd"]) for c in ids],
         "above_nvd": [float(bidx(ref[c]["vendor_band"]) > bidx(ref[c]["nvd_band"])) for c in ids],
         "below_nvd": [float(bidx(ref[c]["vendor_band"]) < bidx(ref[c]["nvd_band"])) for c in ids],
         "diff_nvd": [ref[c]["vendor_score"] - ref[c]["nvd_score"] for c in ids]}
    for k in M:
        v["m_" + k] = [float(ref[c]["vendor"][k] == ref[c]["nvd"][k]) for c in ids]
    for k, x in v.items():
        out[k] = stat(x, rng)
    out["kappa_band_nvd"] = kappa_ci([[(ref[c]["vendor_band"], ref[c]["nvd_band"]) for c in ids]], rng)
    for k in M:
        out["kappa_" + k] = kappa([(ref[c]["vendor"][k], ref[c]["nvd"][k]) for c in ids])
    out["spearman_nvd"] = float(sps.spearmanr([ref[c]["vendor_score"] for c in ids], [ref[c]["nvd_score"] for c in ids])[0])
    out["_per_cve"] = v
    return out


def main(pool_path, sample_path, index_path, fix_dir, raw_dir, key_path, sheets_dir, out_path):
    rng = np.random.default_rng(SEED)
    pool = [r for r in json.load(open(pool_path, encoding="utf-8")) if not r["batch_scored"]]
    sample = json.load(open(sample_path, encoding="utf-8"))
    index = json.load(open(index_path, encoding="utf-8"))
    key = json.load(open(key_path, encoding="utf-8"))
    runs = load_runs(raw_dir)

    def refdata(recs):
        ref = {}
        for r in recs:
            v, n = cvss31.parse(r["vendor"]), cvss31.parse(r["nvd"])
            ref[r["id"]] = {"vendor": v, "nvd": n, "vendor_band": band(v), "nvd_band": band(n),
                            "vendor_score": cvss31.base_score(v), "nvd_score": cvss31.base_score(n),
                            "group": r["group"], "serious": band(v) in SERIOUS and band(n) in SERIOUS}
        return ref

    ref = refdata(sample)
    ids = [r["id"] for r in sample]
    fix_ids = [c for c in ids if c in index]
    nofix_ids = [c for c in ids if c not in index]
    cut = {c: len(open(os.path.join(fix_dir, c + ".patch"), encoding="utf-8", errors="replace").read()) > PATCH_CHARS
           for c in fix_ids}
    S = {"sample": {"n": len(ids), "fix": len(fix_ids), "fix_by_style": dict(Counter(v["style"] for v in index.values())),
                    "fix_cut": sum(cut.values()), "serious": sum(ref[c]["serious"] for c in ids),
                    "serious_fix": sum(ref[c]["serious"] for c in fix_ids),
                    "groups": dict(Counter(ref[c]["group"] for c in ids)),
                    "fix_by_group": dict(Counter(ref[c]["group"] for c in fix_ids)),
                    "pilot": sum(1 for r in sample if r["pilot"]), "human": sum(1 for r in sample if r["human_code"])}}

    # vendor compared with NVD: pool, sample and subsets
    pref = refdata(pool)
    pids = [r["id"] for r in pool]
    S["vendor_pool"] = human_side(pids, pref, rng)
    S["vendor_pool"].pop("_per_cve")
    S["vendor_sample"] = human_side(ids, ref, rng)
    S["vendor_fix"] = human_side(fix_ids, ref, rng)
    S["vendor_nofix"] = human_side(nofix_ids, ref, rng)
    vend_cve = S["vendor_sample"].pop("_per_cve")
    vend_fix_cve = S["vendor_fix"].pop("_per_cve")
    S["vendor_nofix"].pop("_per_cve")
    groups = sorted(set(ref[c]["group"] for c in ids))
    S["vendor_by_group"] = {g: stat([vend_cve["band_nvd"][i] for i, c in enumerate(ids) if ref[c]["group"] == g], rng)
                            for g in groups}

    # models
    rng = np.random.default_rng(SEED + 1)  # one generator per block keeps intervals stable
    S["models"] = {}
    evs = {}
    for model in MODELS:
        for name, kind, idset in (("desc_all", "desc", ids), ("desc_fix", "desc", fix_ids), ("fix_fix", "fix", fix_ids),
                                  ("desc_nofix", "desc", nofix_ids)):
            res = runs.get((model, kind), {})
            ev = evaluate(res, idset, ref)
            evs[(model, name)] = ev
            s = summarize(ev, rng, ref, idset)
            recs = [res.get(c, {}).get(run) for c in idset for run in range(1, RUNS + 1)]
            got = [x for x in recs if x]
            s["calls_expected"], s["calls_found"] = len(recs), len(got)
            s["reasks"] = sum(x["reask"] for x in got)
            s["reask_first_empty"] = sum(x["first_empty"] for x in got)
            s["invalid_after_reask"] = sum(x["vec"] is None for x in got)
            s["cost"] = sum(x["cost"] for x in got)
            s["seconds_mean"] = float(np.mean([x["seconds"] for x in got])) if got else None
            s["out_tokens_mean"] = float(np.mean([x["out_tokens"] or 0 for x in got])) if got else None
            S["models"][f"{model}|{name}"] = s
        # paired differences on the same CVEs
        d, f = evs[(model, "desc_fix")], evs[(model, "fix_fix")]
        S["models"][f"{model}|fix_minus_desc"] = {
            k: stat(np.array(f[k]) - np.array(d[k]), rng)
            for k in ["band_nvd", "vec_nvd", "band_vendor", "stable_vec", "stable_band", "maj_band_nvd", "diff_nvd"]
            + ["m_" + m for m in M]}
        a = evs[(model, "desc_all")]
        S["models"][f"{model}|desc_minus_vendor"] = {
            "band_nvd": stat(np.array(a["band_nvd"]) - np.array(vend_cve["band_nvd"]), rng),
            "vec_nvd": stat(np.array(a["vec_nvd"]) - np.array(vend_cve["vec_nvd"]), rng),
            "maj_band_nvd": stat(np.array(a["maj_band_nvd"]) - np.array(vend_cve["band_nvd"]), rng)}
        # patch cut to 6,000 characters or not
        for label, want in (("cut", True), ("uncut", False)):
            sel = [i for i, c in enumerate(fix_ids) if cut[c] == want]
            S["models"][f"{model}|fix_{label}"] = {
                "n": len(sel), "band_nvd": stat([f["band_nvd"][i] for i in sel], rng),
                "desc_band_nvd": stat([d["band_nvd"][i] for i in sel], rng),
                "change": stat([f["band_nvd"][i] - d["band_nvd"][i] for i in sel], rng)}
        S["models"][f"{model}|by_group"] = {
            g: stat([a["band_nvd"][i] for i, c in enumerate(ids) if ref[c]["group"] == g], rng) for g in groups}
        S["models"][f"{model}|no_pilot"] = stat([a["band_nvd"][i] for i, r in enumerate(sample) if not r["pilot"]], rng)

    # averages over the four models (per-CVE average first, so the interval is over CVEs)
    rng = np.random.default_rng(SEED + 2)
    S["all_models"] = {}
    for name, idset in (("desc_all", ids), ("desc_fix", fix_ids), ("fix_fix", fix_ids), ("desc_nofix", nofix_ids)):
        avg = {}
        for k in ["valid", "band_nvd", "vec_nvd", "band_vendor", "either", "above_nvd", "below_nvd", "diff_nvd",
                  "stable_vec", "stable_band", "maj_band_nvd", "maj_vec_nvd", "under", "maj_under"] + ["m_" + m for m in M]:
            arr = np.array([evs[(model, name)][k] for model in MODELS], dtype=float)
            avg[k] = stat(np.nanmean(arr, axis=0), rng)
        S["all_models"][name] = avg
    for k in ["band_nvd", "vec_nvd", "stable_vec", "stable_band", "maj_band_nvd", "diff_nvd"] + ["m_" + m for m in M]:
        arr = np.array([np.array(evs[(m_, "fix_fix")][k]) - np.array(evs[(m_, "desc_fix")][k]) for m_ in MODELS])
        S["all_models"].setdefault("fix_minus_desc", {})[k] = stat(np.nanmean(arr, axis=0), rng)
    for label, want in (("cut", True), ("uncut", False)):
        sel = [i for i, c in enumerate(fix_ids) if cut[c] == want]
        arr_f = np.array([[evs[(m_, "fix_fix")]["band_nvd"][i] for i in sel] for m_ in MODELS])
        arr_d = np.array([[evs[(m_, "desc_fix")]["band_nvd"][i] for i in sel] for m_ in MODELS])
        S["all_models"]["fix_" + label] = {"n": len(sel), "band_nvd": stat(arr_f.mean(axis=0), rng),
                                           "desc_band_nvd": stat(arr_d.mean(axis=0), rng),
                                           "change": stat((arr_f - arr_d).mean(axis=0), rng)}
    S["all_models"]["by_group"] = {
        g: stat(np.mean([[evs[(m_, "desc_all")]["band_nvd"][i] for i, c in enumerate(ids) if ref[c]["group"] == g]
                         for m_ in MODELS], axis=0), rng) for g in groups}
    # fix-commit selection: description-only agreement on CVEs with and without a fix commit
    rng = np.random.default_rng(SEED + 3)
    with_fix = np.mean([evs[(m_, "desc_fix")]["band_nvd"] for m_ in MODELS], axis=0)
    without = np.mean([evs[(m_, "desc_nofix")]["band_nvd"] for m_ in MODELS], axis=0)
    draws = (with_fix[rng.integers(0, len(with_fix), size=(B, len(with_fix)))].mean(axis=1)
             - without[rng.integers(0, len(without), size=(B, len(without)))].mean(axis=1))
    S["fix_selection"] = {
        "models_desc_with_fix": stat(with_fix, rng), "models_desc_without_fix": stat(without, rng),
        "difference": {"mean": float(with_fix.mean() - without.mean()),
                       "ci": [float(np.percentile(draws, 2.5)), float(np.percentile(draws, 97.5))]},
        "nvd_band_counts_fix": dict(Counter(ref[c]["nvd_band"] for c in fix_ids)),
        "nvd_band_counts_nofix": dict(Counter(ref[c]["nvd_band"] for c in nofix_ids)),
        "nvd_mean_score_fix": float(np.mean([ref[c]["nvd_score"] for c in fix_ids])),
        "nvd_mean_score_nofix": float(np.mean([ref[c]["nvd_score"] for c in nofix_ids])),
        "nvd_av_network_fix": float(np.mean([ref[c]["nvd"]["AV"] == "N" for c in fix_ids])),
        "nvd_av_network_nofix": float(np.mean([ref[c]["nvd"]["AV"] == "N" for c in nofix_ids])),
        "cnas_fix": len({r["cna"] for r in sample if r["id"] in index}),
        "cnas_nofix": len({r["cna"] for r in sample if r["id"] not in index})}

    # split by CNA. VulDB is a vulnerability database that acts as the CNA for many products it does not make
    rng = np.random.default_rng(SEED + 4)
    VULDB = "cna@vuldb.com"
    cna = {r["id"]: r["cna"] for r in sample}
    year = {r["id"]: r["published"][:4] for r in sample}

    def subset(sel):
        v = np.array([vend_cve["band_nvd"][i] for i in sel])
        m = np.mean([[evs[(m_, "desc_all")]["band_nvd"][i] for i in sel] for m_ in MODELS], axis=0)
        mv = np.mean([[evs[(m_, "desc_all")]["band_vendor"][i] for i in sel] for m_ in MODELS], axis=0)
        return {"n": len(sel), "fix": sum(1 for i in sel if ids[i] in index),
                "vuldb": sum(1 for i in sel if cna[ids[i]] == VULDB), "vendor_band_nvd": stat(v, rng),
                "models_band_nvd": stat(m, rng), "models_minus_vendor": stat(m - v, rng),
                "models_band_vendor": stat(mv, rng),
                "vendor_below_nvd": stat([vend_cve["below_nvd"][i] for i in sel], rng),
                "per_model_band_nvd": {m_: float(np.mean([evs[(m_, "desc_all")]["band_nvd"][i] for i in sel])) for m_ in MODELS}}

    S["by_cna"] = {
        "vuldb": subset([i for i, c in enumerate(ids) if cna[c] == VULDB]),
        "other": subset([i for i, c in enumerate(ids) if cna[c] != VULDB]),
        "other_fix": subset([i for i, c in enumerate(ids) if cna[c] != VULDB and c in index]),
        "other_nofix": subset([i for i, c in enumerate(ids) if cna[c] != VULDB and c not in index]),
        "vuldb_fix": subset([i for i, c in enumerate(ids) if cna[c] == VULDB and c in index]),
        "vuldb_nofix": subset([i for i, c in enumerate(ids) if cna[c] == VULDB and c not in index]),
        "all": subset(list(range(len(ids)))),
        "fix": subset([i for i, c in enumerate(ids) if c in index]),
        "nofix": subset([i for i, c in enumerate(ids) if c not in index]),
        "pilot": subset([i for i, r in enumerate(sample) if r["pilot"]]),
        "not_pilot": subset([i for i, r in enumerate(sample) if not r["pilot"]])}
    S["sample_by_year"] = {y: subset([i for i, c in enumerate(ids) if year[c] == y]) for y in ("2023", "2024", "2025")}
    S["pool_by_year"] = {}
    for y in ("2023", "2024", "2025"):
        recs = [r for r in pool if r["published"][:4] == y]
        S["pool_by_year"][y] = {
            "n": len(recs), "vuldb": sum(r["cna"] == VULDB for r in recs),
            "band": stat([float(pref[r["id"]]["vendor_band"] == pref[r["id"]]["nvd_band"]) for r in recs], rng)}
    for label, recs in (("vuldb", [r for r in pool if r["cna"] == VULDB]), ("other", [r for r in pool if r["cna"] != VULDB])):
        S["pool_" + label] = {
            "n": len(recs),
            "band": stat([float(pref[r["id"]]["vendor_band"] == pref[r["id"]]["nvd_band"]) for r in recs], rng),
            "below": stat([float(bidx(pref[r["id"]]["vendor_band"]) < bidx(pref[r["id"]]["nvd_band"])) for r in recs], rng)}
    S["pool_fix"] = sum(1 for r in pool if r["fix"])
    for g in groups:
        S["by_cna"]["group:" + g] = subset([i for i, c in enumerate(ids) if ref[c]["group"] == g])

    # direction of the disagreements with NVD, description-only prompt and fix prompt
    S["directions"] = {}
    for kind in ("desc", "fix"):
        total = {k: Counter() for k in M}
        per_model = {}
        for model in MODELS:
            c_model = {k: Counter() for k in M}
            for cid, rr in runs.get((model, kind), {}).items():
                if cid not in ref:
                    continue
                for rec in rr.values():
                    if rec["vec"]:
                        for k in M:
                            if rec["vec"][k] != ref[cid]["nvd"][k]:
                                c_model[k][f"{rec['vec'][k]}>{ref[cid]['nvd'][k]}"] += 1
                                total[k][f"{rec['vec'][k]}>{ref[cid]['nvd'][k]}"] += 1
            per_model[model] = {k: dict(c.most_common(4)) for k, c in c_model.items()}
        S["directions"][kind] = {"all": {k: dict(c.most_common(5)) for k, c in total.items()}, "per_model": per_model}
    vd = {k: Counter() for k in M}
    for c in ids:
        for k in M:
            if ref[c]["vendor"][k] != ref[c]["nvd"][k]:
                vd[k][f"{ref[c]['vendor'][k]}>{ref[c]['nvd'][k]}"] += 1
    S["directions"]["vendor_sample"] = {k: dict(c.most_common(4)) for k, c in vd.items()}

    # hand-scored cases: four raters, vendor, NVD and the models on the same 20 CVEs
    rng = np.random.default_rng(SEED + 5)
    codes = [k["code"] for k in key]
    hid = {k["code"]: k["id"] for k in key}
    sheets = sorted(glob.glob(os.path.join(sheets_dir, "scoring_sheet_*.xlsx")))
    raters = {os.path.basename(p)[len("scoring_sheet_"):-5].replace("_", " "): load_sheet(p, codes) for p in sheets}
    names = list(raters)
    hids = [hid[c] for c in codes]
    H = {"n": len(codes), "raters": names, "with_fix": sum(1 for c in hids if c in index)}
    rb = {nm: [band(raters[nm][c]) for c in codes] for nm in names}
    rv = {nm: [raters[nm][c] for c in codes] for nm in names}
    H["rater_vs_nvd"] = {
        "band": stat(np.mean([[float(rb[nm][i] == ref[h]["nvd_band"]) for i, h in enumerate(hids)] for nm in names], axis=0), rng),
        "vector": stat(np.mean([[float(rv[nm][i] == ref[h]["nvd"]) for i, h in enumerate(hids)] for nm in names], axis=0), rng)}
    H["rater_vs_vendor"] = {
        "band": stat(np.mean([[float(rb[nm][i] == ref[h]["vendor_band"]) for i, h in enumerate(hids)] for nm in names], axis=0), rng),
        "vector": stat(np.mean([[float(rv[nm][i] == ref[h]["vendor"]) for i, h in enumerate(hids)] for nm in names], axis=0), rng)}
    pairs = list(itertools.combinations(names, 2))
    H["rater_pairs"] = {
        "band": stat(np.mean([[float(rb[a][i] == rb[b][i]) for i in range(len(codes))] for a, b in pairs], axis=0), rng),
        "vector": stat(np.mean([[float(rv[a][i] == rv[b][i]) for i in range(len(codes))] for a, b in pairs], axis=0), rng)}
    for k in M:
        H["rater_pairs"]["m_" + k] = stat(np.mean([[float(rv[a][i][k] == rv[b][i][k]) for i in range(len(codes))]
                                                   for a, b in pairs], axis=0), rng)
        H["rater_vs_nvd"]["m_" + k] = stat(np.mean([[float(rv[nm][i][k] == ref[h]["nvd"][k]) for i, h in enumerate(hids)]
                                                    for nm in names], axis=0), rng)
    H["vendor_vs_nvd"] = {"band": stat([float(ref[h]["vendor_band"] == ref[h]["nvd_band"]) for h in hids], rng),
                          "vector": stat([float(ref[h]["vendor"] == ref[h]["nvd"]) for h in hids], rng)}
    H["models"] = {}
    h_ev, h_with_r = {}, {}
    for model in MODELS:
        res = runs.get((model, "desc"), {})
        ev = evaluate(res, hids, ref)
        h_ev[model] = ev
        with_r = {"band": [], "vector": []}
        with_r.update({"m_" + k: [] for k in M})
        for i, h in enumerate(hids):
            vs = [(res.get(h, {}).get(run) or {}).get("vec") for run in range(1, RUNS + 1)]
            with_r["band"].append(np.mean([v is not None and band(v) == rb[nm][i] for v in vs for nm in names]))
            with_r["vector"].append(np.mean([v is not None and v == rv[nm][i] for v in vs for nm in names]))
            for k in M:
                with_r["m_" + k].append(np.mean([v is not None and v[k] == rv[nm][i][k] for v in vs for nm in names]))
        h_with_r[model] = with_r
        H["models"][model] = {
            "vs_nvd_band": stat(ev["band_nvd"], rng), "vs_nvd_vector": stat(ev["vec_nvd"], rng),
            "vs_vendor_band": stat(ev["band_vendor"], rng), "maj_vs_nvd_band": stat(ev["maj_band_nvd"], rng),
            "vs_raters": {k: stat(v, rng) for k, v in with_r.items()},
            "diff_nvd": stat(ev["diff_nvd"], rng), "above_nvd": stat(ev["above_nvd"], rng),
            "below_nvd": stat(ev["below_nvd"], rng), "valid": stat(ev["valid"], rng)}
    arr = np.array([[np.mean([(runs.get((m_, "desc"), {}).get(h, {}).get(run) or {}).get("vec") is not None
                              and band(runs[(m_, "desc")][h][run]["vec"]) == rb[nm][i]
                              for run in range(1, RUNS + 1) for nm in names]) for i, h in enumerate(hids)] for m_ in MODELS])
    H["all_models_vs_raters_band"] = stat(arr.mean(axis=0), rng)
    arr = np.array([evaluate(runs.get((m_, "desc"), {}), hids, ref)["band_nvd"] for m_ in MODELS])
    H["all_models_vs_nvd_band"] = stat(arr.mean(axis=0), rng)
    rater_nvd = np.mean([[float(rb[nm][i] == ref[h]["nvd_band"]) for i, h in enumerate(hids)] for nm in names], axis=0)
    H["raters_minus_models_vs_nvd_band"] = stat(rater_nvd - arr.mean(axis=0), rng)
    def avg_models(source, k):
        return np.mean([source[m_][k] for m_ in MODELS], axis=0)

    H["all_models"] = {
        "vs_nvd_band": stat(avg_models(h_ev, "band_nvd"), rng), "vs_nvd_vector": stat(avg_models(h_ev, "vec_nvd"), rng),
        "vs_vendor_band": stat(avg_models(h_ev, "band_vendor"), rng),
        "maj_vs_nvd_band": stat(avg_models(h_ev, "maj_band_nvd"), rng),
        "vs_raters_band": stat(avg_models(h_with_r, "band"), rng),
        "vs_raters_vector": stat(avg_models(h_with_r, "vector"), rng),
        "above_nvd": stat(avg_models(h_ev, "above_nvd"), rng), "below_nvd": stat(avg_models(h_ev, "below_nvd"), rng),
        "diff_nvd": stat(np.nanmean([h_ev[m_]["diff_nvd"] for m_ in MODELS], axis=0), rng)}
    for k in M:
        H["all_models"]["vs_raters_m_" + k] = stat(avg_models(h_with_r, "m_" + k), rng)
        H["all_models"]["vs_nvd_m_" + k] = stat(avg_models(h_ev, "m_" + k), rng)
    pair_band = np.mean([[float(rb[a][i] == rb[b][i]) for i in range(len(codes))] for a, b in pairs], axis=0)
    H["rater_pairs_minus_model_vs_raters_band"] = stat(pair_band - avg_models(h_with_r, "band"), rng)
    H["rater_scores"] = {nm: float(np.mean([cvss31.base_score(v) for v in rv[nm]])) for nm in names}
    H["rater_diff_nvd"] = stat(np.mean([[cvss31.base_score(rv[nm][i]) - ref[h]["nvd_score"] for i, h in enumerate(hids)]
                                        for nm in names], axis=0), rng)
    H["rater_above_nvd"] = stat(np.mean([[float(bidx(rb[nm][i]) > bidx(ref[h]["nvd_band"])) for i, h in enumerate(hids)]
                                         for nm in names], axis=0), rng)
    H["rater_below_nvd"] = stat(np.mean([[float(bidx(rb[nm][i]) < bidx(ref[h]["nvd_band"])) for i, h in enumerate(hids)]
                                         for nm in names], axis=0), rng)
    H["examples"] = {}
    for code in ("H01", "H10", "H13"):
        i, h = codes.index(code), hid[code]
        ex = {"id": h, "vendor": [ref[h]["vendor_score"], ref[h]["vendor_band"], cvss31.to_string(ref[h]["vendor"])],
              "nvd": [ref[h]["nvd_score"], ref[h]["nvd_band"], cvss31.to_string(ref[h]["nvd"])],
              "raters": [[cvss31.base_score(rv[nm][i]), rb[nm][i], cvss31.to_string(rv[nm][i])] for nm in names],
              "models": {}}
        for m_ in MODELS:
            vs = [(runs[(m_, "desc")][h].get(run) or {}).get("vec") for run in range(1, RUNS + 1)]
            mj = majority(vs)
            ex["models"][m_] = {"majority": [cvss31.base_score(mj), band(mj), cvss31.to_string(mj)],
                                "runs": [[cvss31.base_score(v), band(v), cvss31.to_string(v)] for v in vs]}
        H["examples"][code] = ex
    S["hand_scored"] = H

    S["cost_total"] = sum(rec["cost"] for res in runs.values() for rr in res.values() for rec in rr.values())
    S["calls_total"] = sum(1 for res in runs.values() for rr in res.values() for rec in rr.values())
    S["reasks_total"] = sum(rec["reask"] for res in runs.values() for rr in res.values() for rec in rr.values())
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(S, fh, indent=1)

    # printout
    def p(s, digits=1):
        if s is None or s.get("mean") is None:
            return "   -   "
        c = s.get("ci")
        return f"{100 * s['mean']:5.{digits}f} [{100 * c[0]:4.1f},{100 * c[1]:5.1f}]" if c else f"{100 * s['mean']:5.{digits}f}"

    def raw(s):
        c = s.get("ci")
        return f"{s['mean']:+.2f} [{c[0]:+.2f},{c[1]:+.2f}]"

    print("SAMPLE", S["sample"])
    for name in ("vendor_pool", "vendor_sample", "vendor_fix", "vendor_nofix"):
        v = S[name]
        print(f"{name:14s} n={v['n']:4d} band {p(v['band_nvd'])} vector {p(v['vec_nvd'])} above {p(v['above_nvd'])} "
              f"below {p(v['below_nvd'])} diff {raw(v['diff_nvd'])} kappa {v['kappa_band_nvd']['mean']:.2f} "
              f"[{v['kappa_band_nvd']['ci'][0]:.2f},{v['kappa_band_nvd']['ci'][1]:.2f}] spearman {v['spearman_nvd']:.2f}")
        print("   metrics " + " ".join(f"{k} {100 * v['m_' + k]['mean']:.1f}/{v['kappa_' + k]}" for k in M))
    print("vendor by group:", {g: p(s) for g, s in S["vendor_by_group"].items()})
    for model in MODELS:
        for name in ("desc_all", "desc_fix", "fix_fix", "desc_nofix"):
            s = S["models"][f"{model}|{name}"]
            print(f"{model.split('/')[1]:22s} {name:10s} n={s['n']:3d} calls {s['calls_found']}/{s['calls_expected']} "
                  f"valid {100 * s['valid']['mean']:5.1f} reask {s['reasks']} (empty {s['reask_first_empty']}) "
                  f"bad {s['invalid_after_reask']} | band {p(s['band_nvd'])} vec {p(s['vec_nvd'])} "
                  f"bandV {p(s['band_vendor'])} either {p(s['either'])}")
            print(f"{'':33s} above {p(s['above_nvd'])} below {p(s['below_nvd'])} diff {raw(s['diff_nvd'])} "
                  f"kappa {s['kappa_band_nvd']['mean']:.2f} [{s['kappa_band_nvd']['ci'][0]:.2f},"
                  f"{s['kappa_band_nvd']['ci'][1]:.2f}] rho {s['spearman_nvd']:.2f} | stabV {p(s['stable_vec'])} "
                  f"stabB {p(s['stable_band'])} 3way {p(s['three_way_metric'])}")
            print(f"{'':33s} MAJ band {p(s['maj_band_nvd'])} vec {p(s['maj_vec_nvd'])} bandV {p(s['maj_band_vendor'])} "
                  f"above {p(s['maj_above_nvd'])} below {p(s['maj_below_nvd'])} in-runs {p(s['maj_in_runs'])} "
                  f"kappa {s['maj_kappa_band_nvd']} rho {s['maj_spearman_nvd']:.2f} | under {p(s['under'])} "
                  f"majunder {p(s['maj_under'])} | ${s['cost']:.3f} {s['seconds_mean'] or 0:.1f}s "
                  f"{s['out_tokens_mean'] or 0:.0f}tok distinct {s['distinct_vectors']} valid runs {s['n_valid']} ties {s['two_valid_tie']}")
            print(f"{'':33s} metrics " + " ".join(f"{k} {100 * s['m_' + k]['mean']:.1f}" for k in M))
        fd = S["models"][f"{model}|fix_minus_desc"]
        print(f"  fix minus desc: band {p(fd['band_nvd'])} vec {p(fd['vec_nvd'])} stabV {p(fd['stable_vec'])} "
              f"stabB {p(fd['stable_band'])} majband {p(fd['maj_band_nvd'])} diff {raw(fd['diff_nvd'])}")
        dv = S["models"][f"{model}|desc_minus_vendor"]
        print(f"  desc minus vendor: band {p(dv['band_nvd'])} vec {p(dv['vec_nvd'])} majband {p(dv['maj_band_nvd'])}")
        for label in ("cut", "uncut"):
            c = S["models"][f"{model}|fix_{label}"]
            print(f"  patch {label:5s} n={c['n']} fix band {p(c['band_nvd'])} desc band {p(c['desc_band_nvd'])} change {p(c['change'])}")
        print("  by group:", {g[:20]: p(s) for g, s in S["models"][f"{model}|by_group"].items()})
        print("  without pilot CVEs:", p(S["models"][f"{model}|no_pilot"]))
    for name, a in S["all_models"].items():
        if name == "by_group":
            print("ALL by group:", {g[:20]: p(s) for g, s in a.items()})
        elif name.startswith("fix_cut") or name.startswith("fix_uncut"):
            print(f"ALL patch {name} n={a['n']} fix band {p(a['band_nvd'])} desc band {p(a['desc_band_nvd'])} change {p(a['change'])}")
        else:
            print(f"ALL {name:14s} " + " ".join(f"{k} {p(v) if k != 'diff_nvd' else raw(v)}" for k, v in a.items()))
    for label, c in S["by_cna"].items():
        print(f"CNA {label:12s} n={c['n']:3d} fix={c['fix']:3d} vendor-NVD {p(c['vendor_band_nvd'])} models-NVD {p(c['models_band_nvd'])} "
              f"models minus vendor {p(c['models_minus_vendor'])} models-vendor {p(c['models_band_vendor'])} "
              f"vendor below NVD {p(c['vendor_below_nvd'])} per model {[round(100 * x, 1) for x in c['per_model_band_nvd'].values()]}")
    for y, c in S["sample_by_year"].items():
        print(f"SAMPLE {y} n={c['n']:3d} fix={c['fix']:3d} vendor-NVD {p(c['vendor_band_nvd'])} models-NVD {p(c['models_band_nvd'])}")
    for y, c in S["pool_by_year"].items():
        print(f"POOL {y} n={c['n']} VulDB {c['vuldb']} vendor-NVD band {p(c['band'])}")
    for label in ("vuldb", "other"):
        c = S["pool_" + label]
        print(f"POOL {label} n={c['n']} vendor-NVD band {p(c['band'])} vendor below {p(c['below'])}")
    print("POOL with GitHub fix commit:", S["pool_fix"])
    print("FIX SELECTION", {k: (p(v) if isinstance(v, dict) and "n" in v else v) for k, v in S["fix_selection"].items()})
    for kind in ("desc", "fix"):
        print("DIRECTIONS", kind, S["directions"][kind]["all"])
    print("DIRECTIONS vendor", S["directions"]["vendor_sample"])
    print("HAND-SCORED n", H["n"], "with fix", H["with_fix"])
    print("  raters vs NVD band", p(H["rater_vs_nvd"]["band"]), "vector", p(H["rater_vs_nvd"]["vector"]))
    print("  raters vs vendor band", p(H["rater_vs_vendor"]["band"]), "vector", p(H["rater_vs_vendor"]["vector"]))
    print("  rater pairs band", p(H["rater_pairs"]["band"]), "vector", p(H["rater_pairs"]["vector"]))
    print("  vendor vs NVD band", p(H["vendor_vs_nvd"]["band"]), "vector", p(H["vendor_vs_nvd"]["vector"]))
    print("  rater pairs metrics " + " ".join(f"{k} {100 * H['rater_pairs']['m_' + k]['mean']:.1f}" for k in M))
    print("  raters vs NVD metrics " + " ".join(f"{k} {100 * H['rater_vs_nvd']['m_' + k]['mean']:.1f}" for k in M))
    for model in MODELS:
        h = H["models"][model]
        print(f"  {model.split('/')[1]:22s} vs NVD band {p(h['vs_nvd_band'])} vec {p(h['vs_nvd_vector'])} maj {p(h['maj_vs_nvd_band'])} "
              f"| vs raters band {p(h['vs_raters']['band'])} vec {p(h['vs_raters']['vector'])} | vs vendor {p(h['vs_vendor_band'])} "
              f"| diff {raw(h['diff_nvd'])} above {p(h['above_nvd'])} below {p(h['below_nvd'])}")
        print(f"{'':25s} vs raters metrics " + " ".join(f"{k} {100 * h['vs_raters']['m_' + k]['mean']:.1f}" for k in M))
    print("  all models vs raters band", p(H["all_models_vs_raters_band"]), "| vs NVD band", p(H["all_models_vs_nvd_band"]),
          "| raters minus models vs NVD", p(H["raters_minus_models_vs_nvd_band"]))
    am = H["all_models"]
    print("  ALL MODELS on the 20: vs NVD band", p(am["vs_nvd_band"]), "vector", p(am["vs_nvd_vector"]), "| vs raters band",
          p(am["vs_raters_band"]), "vector", p(am["vs_raters_vector"]), "| vs vendor band", p(am["vs_vendor_band"]),
          "| maj vs NVD", p(am["maj_vs_nvd_band"]), "| above", p(am["above_nvd"]), "below", p(am["below_nvd"]),
          "diff", raw(am["diff_nvd"]))
    print("  all models vs raters metrics " + " ".join(f"{k} {100 * am['vs_raters_m_' + k]['mean']:.1f}" for k in M))
    print("  all models vs NVD metrics    " + " ".join(f"{k} {100 * am['vs_nvd_m_' + k]['mean']:.1f}" for k in M))
    print("  rater pairs minus model-vs-rater band", p(H["rater_pairs_minus_model_vs_raters_band"]),
          "| raters diff NVD", raw(H["rater_diff_nvd"]), "above", p(H["rater_above_nvd"]), "below", p(H["rater_below_nvd"]))
    print(f"TOTAL calls {S['calls_total']} re-asks {S['reasks_total']} cost ${S['cost_total']:.3f}")


if __name__ == "__main__":
    main(*sys.argv[1:9])
