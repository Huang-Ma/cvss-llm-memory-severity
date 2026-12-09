"""Put together the full 200-CVE sample and download NVD's reference lists for the
CVEs without a GitHub fix commit.

usage: python final_sample.py pool.json working.json pilot.json key.json out_dir
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
UA = "course-project-script/1.0"
PAUSE = 6.5


def main(pool_path, working_path, pilot_path, key_path, out):
    pool = {r["id"]: r for r in json.load(open(pool_path, encoding="utf-8"))}
    working = json.load(open(working_path, encoding="utf-8"))
    pilot_ids = {r["id"] for r in json.load(open(pilot_path, encoding="utf-8"))}
    key = json.load(open(key_path, encoding="utf-8"))
    sample = []
    for r in working:
        sample.append(dict(r, human_code=None, pilot=r["id"] in pilot_ids))
    for k in key:
        sample.append(dict(pool[k["id"]], human_code=k["code"], pilot=False))
    assert len(sample) == 200 and len({r["id"] for r in sample}) == 200
    os.makedirs(os.path.join(out, "nvd_refs"), exist_ok=True)
    with open(os.path.join(out, "sample.json"), "w", encoding="utf-8") as f:
        json.dump(sample, f, indent=1)
    need = [r["id"] for r in sample if not r["fix"]]
    print("sample:", len(sample), "| with GitHub fix:", len(sample) - len(need), "| to look up:", len(need), flush=True)
    done = 0
    for cid in need:
        path = os.path.join(out, "nvd_refs", cid + ".json")
        if os.path.exists(path) and os.path.getsize(path) > 0:
            done += 1
            continue
        for attempt in range(4):
            try:
                req = urllib.request.Request(API + cid, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                refs = data["vulnerabilities"][0]["cve"].get("references", [])
                with open(path, "w", encoding="utf-8") as f:
                    json.dump({"id": cid, "references": refs}, f)
                done += 1
                break
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, KeyError, IndexError) as ex:
                print(cid, "error", ex, flush=True)
                time.sleep(15 * (attempt + 1))
        if done % 20 == 0:
            print("looked up", done, "of", len(need), flush=True)
        time.sleep(PAUSE)
    print("reference lists saved:", done, "of", len(need), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:6])
