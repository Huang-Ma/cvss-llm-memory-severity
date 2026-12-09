"""Build the pool: CVEs that have both a vendor (CNA) and an NVD CVSS 3.1 vector.

usage: python build_dataset.py raw_dir pool.json
"""
import glob
import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss31

NVD = "nvd@nist.gov"
CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
KERNEL_CNA = "416baaa9-dc9f-4396-8d5f-8c081fb06d67"
GROUPS = {
    "CWE-416": "Use after free",
    "CWE-787": "Out-of-bounds write",
    "CWE-125": "Out-of-bounds read",
    "CWE-476": "NULL pointer dereference",
    "CWE-119": "Buffer overflow",
    "CWE-120": "Buffer overflow",
    "CWE-121": "Buffer overflow",
    "CWE-122": "Buffer overflow",
}
PRIORITY = ["CWE-416", "CWE-787", "CWE-125", "CWE-476", "CWE-122", "CWE-121", "CWE-120", "CWE-119"]
GH_COMMIT = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s]+)/commit/([0-9a-fA-F]{7,40})")


def cwes_by_source(cve):
    out = {}
    for w in cve.get("weaknesses", []):
        ids = [d["value"] for d in w.get("description", []) if d.get("value", "").startswith("CWE-")]
        out.setdefault(w.get("source"), []).extend(ids)
    return out


def pick_group(cve):
    by_src = cwes_by_source(cve)
    for src in [NVD, cve.get("sourceIdentifier")] + list(by_src):
        ids = [c for c in by_src.get(src, []) if c in GROUPS]
        if ids:
            best = min(ids, key=PRIORITY.index)
            return best, GROUPS[best]
    return None, None


def vectors(cve):
    found = {}
    for m in cve.get("metrics", {}).get("cvssMetricV31", []):
        src = m.get("source")
        vec = m.get("cvssData", {}).get("vectorString")
        if not cvss31.parse(vec):
            continue
        if src == NVD:
            found["nvd"] = vec
        elif src == CISA_ADP:
            found["cisa"] = vec
        elif src == cve.get("sourceIdentifier"):
            found["vendor"] = vec
    return found


def fix_commit(cve):
    tagged, untagged = [], []
    for r in cve.get("references", []):
        m = GH_COMMIT.match(r.get("url", ""))
        if not m:
            continue
        item = {"owner": m.group(1), "repo": m.group(2), "sha": m.group(3), "url": m.group(0)}
        (tagged if "Patch" in r.get("tags", []) else untagged).append(item)
    return (tagged or untagged or [None])[0]


def main(raw_dir, out_path):
    seen, pool = set(), []
    fetched = 0
    stats = Counter()
    for path in sorted(glob.glob(os.path.join(raw_dir, "*.json"))):
        with open(path, encoding="utf-8") as f:
            page = json.load(f)
        for v in page.get("vulnerabilities", []):
            cve = v["cve"]
            fetched += 1
            if cve["id"] in seen:
                continue
            seen.add(cve["id"])
            stats["unique"] += 1
            if cve.get("vulnStatus") == "Rejected":
                continue
            cwe, group = pick_group(cve)
            if not group:
                stats["no memory CWE"] += 1
                continue
            vec = vectors(cve)
            if "nvd" in vec:
                stats["has NVD 3.1"] += 1
            if "vendor" in vec:
                stats["has vendor 3.1"] += 1
            if not ("nvd" in vec and "vendor" in vec):
                continue
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            pool.append({
                "id": cve["id"],
                "published": cve.get("published", "")[:10],
                "cna": cve.get("sourceIdentifier"),
                "cwe": cwe,
                "group": group,
                "description": desc,
                "vendor": vec["vendor"],
                "nvd": vec["nvd"],
                "cisa": vec.get("cisa"),
                "fix": fix_commit(cve),
                # the Linux kernel CNA added CVSS vectors to its old records in one batch on 2026-08-05,
                # years after publication, so these are kept out of the study sample
                "batch_scored": cve.get("sourceIdentifier") == KERNEL_CNA,
            })
    pool.sort(key=lambda r: r["id"])
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(pool, f, indent=1)
    print("records fetched (with duplicates):", fetched)
    for k, n in stats.items():
        print(f"{k}: {n}")
    print("pool with vendor + NVD 3.1 vectors:", len(pool))
    print("by group:", Counter(r["group"] for r in pool).most_common())
    print("by year:", sorted(Counter(r["published"][:4] for r in pool).items()))
    print("with GitHub fix commit:", sum(1 for r in pool if r["fix"]))
    print("fix by group:", Counter(r["group"] for r in pool if r["fix"]).most_common())
    print("with CISA vector:", sum(1 for r in pool if r["cisa"]))
    print("distinct CNAs:", len(set(r["cna"] for r in pool)))
    study = [r for r in pool if not r["batch_scored"]]
    print("batch-scored kernel records:", len(pool) - len(study))
    print("study pool:", len(study), "| CNAs:", len(set(r["cna"] for r in study)))
    print("study pool by group:", Counter(r["group"] for r in study).most_common())
    print("study pool by year:", sorted(Counter(r["published"][:4] for r in study).items()))
    print("study pool with GitHub fix:", sum(1 for r in study if r["fix"]),
          Counter(r["group"] for r in study if r["fix"]).most_common())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
