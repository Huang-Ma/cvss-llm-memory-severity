"""Get the GitHub fix commit (.patch) for each pilot CVE.

usage: python fetch_fixes.py pilot.json out_dir
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

UA = "course-project-script/1.0"


def main(pilot_path, out):
    os.makedirs(out, exist_ok=True)
    with open(pilot_path, encoding="utf-8") as f:
        pilot = json.load(f)
    ok = 0
    for r in pilot:
        path = os.path.join(out, r["id"] + ".patch")
        if os.path.exists(path) and os.path.getsize(path) > 0:
            ok += 1
            continue
        fx = r["fix"]
        url = f"https://github.com/{fx['owner']}/{fx['repo']}/commit/{fx['sha']}.patch"
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = resp.read()
                with open(path, "wb") as f:
                    f.write(data)
                ok += 1
                print(r["id"], "ok", len(data), "bytes", flush=True)
                break
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as ex:
                print(r["id"], "error", ex, flush=True)
                time.sleep(5 * (attempt + 1))
        time.sleep(1)
    print("patches available:", ok, "of", len(pilot))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
