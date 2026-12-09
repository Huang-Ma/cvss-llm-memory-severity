"""Write dataset_200_cves.csv, one row per CVE with the human and LLM scores.

usage: python final_export.py sample.json fix_index.json raw_dir key.json sheets_dir out.csv
"""
import csv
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


def main(sample_path, index_path, raw_dir, key_path, sheets_dir, out_path):
    sample = json.load(open(sample_path, encoding="utf-8"))
    index = json.load(open(index_path, encoding="utf-8"))
    key = json.load(open(key_path, encoding="utf-8"))
    codes = [k["code"] for k in key]
    raters = {os.path.basename(p)[len("scoring_sheet_"):-5]: load_sheet(p, codes)
              for p in sorted(glob.glob(os.path.join(sheets_dir, "scoring_sheet_*.xlsx")))}
    runs = load_runs(raw_dir)
    head = ["cve", "published", "cna", "cwe", "group", "pilot", "hand_code", "vendor_vector", "vendor_score", "vendor_band",
            "nvd_vector", "nvd_score", "nvd_band", "fix_link", "fix_chars_cut"]
    head += [f"hand_{name}" for name in raters]
    for model in MODELS:
        m = model.split("/")[1]
        for kind in ("desc", "fix"):
            head += [f"{m}_{kind}_run{r}" for r in range(1, RUNS + 1)] + [f"{m}_{kind}_majority"]
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(head)
        for r in sample:
            v, n = cvss31.parse(r["vendor"]), cvss31.parse(r["nvd"])
            fix = index.get(r["id"])
            cut = ""
            if fix:
                text = open(os.path.join(os.path.dirname(index_path), "..", "fixes", r["id"] + ".patch"),
                            encoding="utf-8", errors="replace").read()
                cut = "yes" if len(text) > 6000 else "no"
            row = [r["id"], r["published"], r["cna"], r["cwe"], r["group"], "yes" if r["pilot"] else "no",
                   r["human_code"] or "", cvss31.to_string(v), cvss31.base_score(v), band(v),
                   cvss31.to_string(n), cvss31.base_score(n), band(n), fix["link"] if fix else "", cut]
            for name, sheet in raters.items():
                row.append(cvss31.to_string(sheet[r["human_code"]]) if r["human_code"] else "")
            for model in MODELS:
                for kind in ("desc", "fix"):
                    rr = runs.get((model, kind), {}).get(r["id"], {})
                    vs = [(rr.get(run) or {}).get("vec") for run in range(1, RUNS + 1)]
                    mj = majority(vs)
                    row += [cvss31.to_string(x) if x else "" for x in vs] + [cvss31.to_string(mj) if mj else ""]
            w.writerow(row)
    print("rows:", len(sample), "| columns:", len(head))


if __name__ == "__main__":
    main(*sys.argv[1:7])
