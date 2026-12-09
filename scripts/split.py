"""Draw the 200-CVE sample, set aside the 20 hand-scoring cases, pick the 30 pilot CVEs.

usage: python split.py pool.json out_dir

The 20 hand-scoring cases are drawn first (4 per group). Only their descriptions go on the
scoring sheet. The IDs and published vectors go into a key file and its SHA-256 is recorded.
"""
import hashlib
import json
import os
import random
import re
import sys
from collections import defaultdict

SEED = 6614
PER_GROUP, HUMAN_PER_GROUP, PILOT_PER_GROUP = 40, 4, 6
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def scrub(text):
    return CVE_RE.sub("[CVE ID removed]", text)


def main(pool_path, out):
    with open(pool_path, encoding="utf-8") as f:
        pool = [r for r in json.load(f) if not r["batch_scored"]]
    rng = random.Random(SEED)
    by_group = defaultdict(list)
    for r in pool:
        by_group[r["group"]].append(r)
    groups = sorted(by_group)

    study, human, pilot = [], [], []
    for g in groups:
        # require at least half of each group's sample to have a fix commit so the
        # description-plus-fix prompt can be tested on every group
        with_fix = [r for r in by_group[g] if r["fix"]]
        without = [r for r in by_group[g] if not r["fix"]]
        rng.shuffle(with_fix)
        rng.shuffle(without)
        n_fix = min(len(with_fix), max(PER_GROUP // 2, PER_GROUP - len(without)))
        picked = with_fix[:n_fix] + without[:PER_GROUP - n_fix]
        rng.shuffle(picked)
        study.extend(picked)
        human_g = picked[:HUMAN_PER_GROUP]
        human.extend(human_g)
        rest = [r for r in picked[HUMAN_PER_GROUP:] if r["fix"]]
        pilot.extend(rest[:PILOT_PER_GROUP])

    human_ids = {r["id"] for r in human}
    os.makedirs(os.path.join(out, "human_review"), exist_ok=True)

    # scoring sheet: codes and scrubbed descriptions only
    rng.shuffle(human)
    sheet = os.path.join(out, "human_review", "scoring_sheet.csv")
    key = []
    with open(sheet, "w", encoding="utf-8", newline="") as f:
        f.write("code,description,AV,AC,PR,UI,S,C,I,A\n")
        for i, r in enumerate(human, 1):
            code = f"H{i:02d}"
            desc = scrub(r["description"]).replace('"', '""')
            f.write(f'{code},"{desc}",,,,,,,,\n')
            key.append({"code": code, "id": r["id"], "group": r["group"],
                        "vendor": r["vendor"], "nvd": r["nvd"], "cisa": r["cisa"]})
    key_path = os.path.join(out, "human_review", "sealed_key.json")
    blob = json.dumps(key, indent=1).encode("utf-8")
    with open(key_path, "wb") as f:
        f.write(blob)
    digest = hashlib.sha256(blob).hexdigest()
    with open(key_path + ".sha256", "w", encoding="utf-8") as f:
        f.write(digest + "  sealed_key.json\n")

    # working files never contain the human-review cases
    working = [r for r in study if r["id"] not in human_ids]
    assert not any(r["id"] in human_ids for r in pilot)
    with open(os.path.join(out, "study_working.json"), "w", encoding="utf-8") as f:
        json.dump(working, f, indent=1)
    with open(os.path.join(out, "pilot.json"), "w", encoding="utf-8") as f:
        json.dump(pilot, f, indent=1)

    print("study sample:", len(study), "| human review:", len(human), "| working:", len(working),
          "| pilot:", len(pilot))
    print("study with fix:", sum(1 for r in study if r["fix"]))
    print("pilot by group:", {g: sum(1 for r in pilot if r["group"] == g) for g in groups})
    print("sealed key sha256:", digest)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
