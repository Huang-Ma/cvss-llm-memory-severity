"""Get the fix commit (message + diff) for every sample CVE that links one.

usage: python final_fixes.py sample.json refs_dir fix_dir index.json

GitHub commits come from the pool record. For the other CVEs we take the first commit
link in NVD's reference list (GitLab/Gitea, cgit, gitweb, Gitiles).
"""
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

UA = "course-project-script/1.0"
SHA = r"[0-9a-fA-F]{7,40}"
MAX_BYTES = 3_000_000

STYLES = [
    ("gitlab", re.compile(rf"^https?://[^/\s]+/.+/-/commit/{SHA}/?$"), lambda u: u.rstrip("/") + ".patch"),
    ("cgit", re.compile(rf"^https?://[^/\s]+/.*/commit/?\?(?:[^#\s]*&)?id={SHA}"),
     lambda u: re.sub(r"/commit/?\?", "/patch/?", u, count=1)),
    ("gitweb", re.compile(rf"^https?://[^/\s]+/.*[?;&]a=commit(?:diff)?[;&].*h={SHA}"),
     lambda u: re.sub(r"a=commit(?:diff)?", "a=patch", u, count=1)),
    ("gitiles", re.compile(rf"^https?://[^/\s]+\.googlesource\.com/.+/\+/{SHA}/?$"),
     lambda u: u.rstrip("/") + "%5E%21/?format=TEXT"),
    ("path", re.compile(rf"^https?://(?!github\.com/)[^/\s]+/.+/commits?/{SHA}/?$"), lambda u: u.rstrip("/") + ".patch"),
]


def looks_like_patch(text):
    return "diff --git" in text or (re.search(r"^--- ", text, re.M) and re.search(r"^\+\+\+ ", text, re.M))


def fetch(url):
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.read(MAX_BYTES), None
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as ex:
            last = str(ex)
            time.sleep(5 * (attempt + 1))
    return None, last


def other_host_candidates(refs):
    tagged, untagged = [], []
    for r in refs:
        url = r.get("url", "")
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            continue
        for style, pat, to_patch in STYLES:
            if pat.match(url):
                item = (style, url, to_patch(url))
                (tagged if "Patch" in r.get("tags", []) else untagged).append(item)
                break
    return tagged + untagged


def main(sample_path, refs_dir, fix_dir, index_path):
    os.makedirs(fix_dir, exist_ok=True)
    sample = json.load(open(sample_path, encoding="utf-8"))
    index = json.load(open(index_path, encoding="utf-8")) if os.path.exists(index_path) else {}
    unmatched_hosts = Counter()
    for r in sample:
        cid = r["id"]
        path = os.path.join(fix_dir, cid + ".patch")
        if cid in index and os.path.exists(path) and os.path.getsize(path) > 0:
            continue
        if r["fix"]:
            fx = r["fix"]
            cands = [("github", fx["url"], f"https://github.com/{fx['owner']}/{fx['repo']}/commit/{fx['sha']}.patch")]
        else:
            rp = os.path.join(refs_dir, cid + ".json")
            if not os.path.exists(rp):
                continue
            refs = json.load(open(rp, encoding="utf-8"))["references"]
            cands = other_host_candidates(refs)
            if not cands:
                for ref in refs:
                    if "Patch" in ref.get("tags", []):
                        unmatched_hosts[urllib.parse.urlsplit(ref.get("url", "")).netloc] += 1
                continue
        if os.path.exists(path) and os.path.getsize(path) > 0 and r["fix"]:
            index[cid] = {"style": "github", "link": cands[0][1], "bytes": os.path.getsize(path)}
            continue
        for style, link, patch_url in cands:
            data, err = fetch(patch_url)
            time.sleep(1)
            if data is None:
                print(cid, style, "error", err, flush=True)
                continue
            if style == "gitiles":
                try:
                    data = base64.b64decode(data)
                except ValueError:
                    pass
            text = data.decode("utf-8", "replace")
            if not looks_like_patch(text):
                print(cid, style, "not a patch:", patch_url, flush=True)
                continue
            with open(path, "wb") as f:
                f.write(data)
            index[cid] = {"style": style, "link": link, "bytes": len(data)}
            print(cid, style, "ok", len(data), "bytes", flush=True)
            break
        with open(index_path, "w", encoding="utf-8") as f:
            json.dump(index, f, indent=1)
    with open(index_path, "w", encoding="utf-8") as f:
        json.dump(index, f, indent=1)
    print("patches:", len(index), "of", len(sample), "| by style:", dict(Counter(v["style"] for v in index.values())))
    if unmatched_hosts:
        print("hosts of Patch-tagged links with no supported commit link:", unmatched_hosts.most_common(25))


if __name__ == "__main__":
    main(*sys.argv[1:5])
