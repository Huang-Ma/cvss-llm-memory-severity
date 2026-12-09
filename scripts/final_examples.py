"""Print everything about a few CVEs, for the disagreement examples.

usage: python final_examples.py sample.json raw_dir key.json sheets_dir id_or_code ...
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss31
from analyze import band
from final_analyze import load_runs, majority
from final_run import MODELS, RUNS
from score_humans import load_sheet

M = cvss31.METRICS


def short(v):
    return "/".join(f"{k}:{v[k]}" for k in M) + f" {cvss31.base_score(v)} {band(v)}" if v else "unusable"


def main(sample_path, raw_dir, key_path, sheets_dir, wanted):
    sample = {r["id"]: r for r in json.load(open(sample_path, encoding="utf-8"))}
    key = json.load(open(key_path, encoding="utf-8"))
    by_code = {k["code"]: k["id"] for k in key}
    code_of = {k["id"]: k["code"] for k in key}
    codes = [k["code"] for k in key]
    raters = {os.path.basename(p)[len("scoring_sheet_"):-5].replace("_", " "): load_sheet(p, codes)
              for p in sorted(glob.glob(os.path.join(sheets_dir, "scoring_sheet_*.xlsx")))}
    runs = load_runs(raw_dir)
    for w in wanted:
        cid = by_code.get(w, w)
        r = sample[cid]
        nvd = cvss31.parse(r["nvd"])
        print("=" * 100)
        print(cid, code_of.get(cid, ""), "|", r["group"], "|", r["cwe"], "| fix:", bool(r["fix"]))
        print("DESCRIPTION:", " ".join(r["description"].split()))
        print("vendor:", short(cvss31.parse(r["vendor"])))
        print("NVD:   ", short(nvd))
        if cid in code_of:
            for name, sheet in raters.items():
                print(f"{name:18s}", short(sheet[code_of[cid]]))
        for kind in ("desc", "fix"):
            for model in MODELS:
                rr = runs.get((model, kind), {}).get(cid)
                if not rr:
                    continue
                vs = [(rr.get(run) or {}).get("vec") for run in range(1, RUNS + 1)]
                print(f"--- {model} [{kind}] majority: {short(majority(vs))}")
                for run in range(1, RUNS + 1):
                    print(f"    run {run}: {short(vs[run - 1])}")
                first = rr.get(1) or {}
                if first.get("vec"):
                    for k in M:
                        if first["vec"][k] != nvd[k]:
                            print(f"    reason {k}={first['vec'][k]} (NVD {nvd[k]}): {str(first['reasons'].get(k, ''))[:260]}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:])
