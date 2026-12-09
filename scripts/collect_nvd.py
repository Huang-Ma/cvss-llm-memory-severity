"""Download the memory CVE records (2023-2025) from the NVD API, one JSON file per page.

usage: python collect_nvd.py out_dir
"""
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CWES = ["CWE-787", "CWE-125", "CWE-416", "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-476"]
START, END = dt.date(2023, 1, 1), dt.date(2025, 12, 31)
UA = "course-project-script/1.0"
PAUSE = 6.5


def windows():
    s = START
    while s <= END:
        e = min(s + dt.timedelta(days=119), END)
        yield s, e
        s = e + dt.timedelta(days=1)


def fetch(params):
    url = API + "?" + "&".join(f"{k}={v}" for k, v in params.items()) + "&noRejected"
    for attempt in range(6):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as ex:
            wait = 30 * (attempt + 1)
            print(f"  retry {attempt + 1} after {wait}s: {ex}", flush=True)
            time.sleep(wait)
    raise RuntimeError("giving up on " + url)


def main(out):
    os.makedirs(out, exist_ok=True)
    total = 0
    for cwe in CWES:
        for s, e in windows():
            idx = 0
            while True:
                name = os.path.join(out, f"{cwe}_{s.isoformat()}_{idx}.json")
                if os.path.exists(name):
                    with open(name, encoding="utf-8") as f:
                        page = json.load(f)
                else:
                    page = fetch({
                        "cweId": cwe,
                        "pubStartDate": f"{s.isoformat()}T00:00:00.000",
                        "pubEndDate": f"{e.isoformat()}T23:59:59.999",
                        "resultsPerPage": 2000,
                        "startIndex": idx,
                    })
                    with open(name, "w", encoding="utf-8") as f:
                        json.dump(page, f)
                    time.sleep(PAUSE)
                n = len(page.get("vulnerabilities", []))
                total += n
                print(f"{cwe} {s}..{e} start {idx}: {n} of {page.get('totalResults')}", flush=True)
                idx += n
                if n == 0 or idx >= page.get("totalResults", 0):
                    break
    print("records fetched", total)


if __name__ == "__main__":
    main(sys.argv[1])
