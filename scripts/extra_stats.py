"""A few more pilot numbers: invalid replies, direction of errors, prompt effect.

usage: python extra_stats.py pilot.json raw_dir summary.json
"""
import glob
import json
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss31
from analyze import extract_vector, band
from score_llms import MODELS

pilot = json.load(open(sys.argv[1], encoding="utf-8"))
nvd = {r["id"]: cvss31.parse(r["nvd"]) for r in pilot}
vendor = {r["id"]: cvss31.parse(r["vendor"]) for r in pilot}
summary = json.load(open(sys.argv[3], encoding="utf-8"))

invalid = Counter()
direction = defaultdict(Counter)   # metric -> "model>nvd" counts, all models, both prompts
direction_kind = {"desc": defaultdict(Counter), "fix": defaultdict(Counter)}
for model in MODELS:
    for p in glob.glob(os.path.join(sys.argv[2], model.replace("/", "__"), "*.json")):
        d = json.load(open(p, encoding="utf-8"))
        job = d["_job"]
        vec, _ = extract_vector(d)
        if not vec:
            ch = d["choices"][0]
            text = (ch["message"].get("content") or "")
            reason = ch.get("finish_reason")
            if not text.strip():
                cause = f"empty reply (finish {reason})"
            elif "CVSS:3.0" in text.upper():
                cause = "CVSS 3.0 prefix"
            else:
                cause = f"no valid vector (finish {reason})"
            invalid[(model, cause)] += 1
            continue
        ref = nvd[job["id"]]
        for k in cvss31.METRICS:
            if vec[k] != ref[k]:
                direction[k][f"{vec[k]}>{ref[k]}"] += 1
                direction_kind[job["kind"]][k][f"{vec[k]}>{ref[k]}"] += 1

print("invalid replies:")
for (m, c), n in sorted(invalid.items()):
    print(f"  {m:32s} {c:40s} {n}")
print("model value > NVD value, all models and prompts:")
for k in cvss31.METRICS:
    print(f"  {k}: {dict(direction[k].most_common(4))}")

mods = summary["models"]
for key in ["nvd_band", "nvd_vector", "vendor_band", "band_matches_either", "stable_vector", "stable_band",
            "nvd_mean_diff", "nvd_higher_band", "nvd_lower_band", "under_serious"] + ["nvd_" + m for m in cvss31.METRICS]:
    d = [mods[f"{m}|desc"][key] for m in MODELS]
    f = [mods[f"{m}|fix"][key] for m in MODELS]
    print(f"{key:20s} desc avg {sum(d) / len(d):7.3f}  fix avg {sum(f) / len(f):7.3f}  change {sum(f) / len(f) - sum(d) / len(d):+7.3f}")
print("kappa band vs NVD:", {k: round(v["nvd_kappa_band"], 3) for k, v in mods.items()})
print("mean seconds:", {k: round(v["seconds_mean"], 1) for k, v in mods.items()})
print("mean output tokens:", {k: round(v["out_tokens_mean"]) for k, v in mods.items()})
