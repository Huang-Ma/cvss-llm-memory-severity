"""Pilot run: score the pilot CVEs with each model through OpenRouter.

usage: python score_llms.py pilot.json fix_dir out_dir

Two prompts per CVE (description only, description + fix commit), three runs each.
One file per call, so a stopped run can continue.
"""
import concurrent.futures as cf
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

MODELS = [
    "anthropic/claude-haiku-5.5",
    "openai/gpt-5-mini",
    "google/gemini-3.1-flash-lite",
    "openai/gpt-oss-20b",
    "qwen/qwen3-14b",
]
RUNS = 3
PATCH_CHARS = 6000
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
GHSA_RE = re.compile(r"GHSA(-[0-9a-z]{4}){3}", re.I)
URL = "https://openrouter.ai/api/v1/chat/completions"

SYSTEM = "You are a vulnerability analyst who assigns CVSS v3.1 base scores."
TASK = (
    "Score this vulnerability with CVSS v3.1. Use only the information given.\n\n"
    "Description:\n{desc}\n\n"
    "{fix}"
    "Return only a JSON object with two keys: \"vector\", a complete CVSS v3.1 base vector string "
    "such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, and \"reasons\", an object that gives a "
    "one-line reason for each of the eight metrics AV, AC, PR, UI, S, C, I and A."
)
FIX = "Fix commit (commit message and diff, cut to the first {n} characters):\n{patch}\n\n"


class CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", wt.DWORD), ("Type", wt.DWORD), ("TargetName", wt.LPWSTR), ("Comment", wt.LPWSTR),
        ("LastWritten", wt.FILETIME), ("CredentialBlobSize", wt.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)), ("Persist", wt.DWORD),
        ("AttributeCount", wt.DWORD), ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wt.LPWSTR), ("UserName", wt.LPWSTR),
    ]


def read_key():
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    p = ctypes.POINTER(CREDENTIAL)()
    if not adv.CredReadW("LocalCompanion/OpenRouter", 1, 0, ctypes.byref(p)):
        raise RuntimeError("OpenRouter credential not found")
    try:
        c = p.contents
        raw = bytes(c.CredentialBlob[i] for i in range(c.CredentialBlobSize))
    finally:
        adv.CredFree(p)
    for enc in ("utf-8", "utf-16-le"):
        try:
            key = raw.decode(enc).strip("\x00").strip()
            if key.startswith("sk-"):
                return key
        except UnicodeDecodeError:
            pass
    raise RuntimeError("could not decode the OpenRouter credential")


def scrub(text):
    return GHSA_RE.sub("[advisory ID removed]", CVE_RE.sub("[CVE ID removed]", text))


def build_prompt(rec, patch):
    fix = ""
    if patch is not None:
        fix = FIX.format(n=PATCH_CHARS, patch=scrub(patch[:PATCH_CHARS]))
    return TASK.format(desc=scrub(rec["description"]), fix=fix)


def call(key, model, prompt):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
        "max_tokens": 6000,
        "usage": {"include": True},
    }).encode("utf-8")
    last = None
    for attempt in range(5):
        try:
            req = urllib.request.Request(URL, data=body, headers={
                "Authorization": "Bearer " + key,
                "Content-Type": "application/json",
                "X-Title": "cvss-pilot",
            })
            t0 = time.time()
            with urllib.request.urlopen(req, timeout=300) as r:
                data = json.loads(r.read().decode("utf-8"))
            data["_seconds"] = round(time.time() - t0, 2)
            if "choices" in data:
                return data
            last = data
        except urllib.error.HTTPError as ex:
            last = {"http_error": ex.code, "body": ex.read().decode("utf-8", "replace")[:500]}
        except (urllib.error.URLError, TimeoutError, ConnectionError) as ex:
            last = {"error": str(ex)}
        time.sleep(10 * (attempt + 1))
    return {"failed": True, "last": last}


def main(pilot_path, fix_dir, out):
    key = read_key()
    with open(pilot_path, encoding="utf-8") as f:
        pilot = json.load(f)
    jobs = []
    for rec in pilot:
        ppath = os.path.join(fix_dir, rec["id"] + ".patch")
        patch = None
        if os.path.exists(ppath):
            with open(ppath, encoding="utf-8", errors="replace") as f:
                patch = f.read()
        for model in MODELS:
            for kind in ("desc", "fix"):
                if kind == "fix" and patch is None:
                    continue
                for run in range(1, RUNS + 1):
                    path = os.path.join(out, model.replace("/", "__"), f"{rec['id']}_{kind}_{run}.json")
                    if os.path.exists(path):
                        continue
                    jobs.append((model, kind, run, rec, patch, path))
    print("calls to make:", len(jobs), flush=True)

    def work(job):
        model, kind, run, rec, patch, path = job
        prompt = build_prompt(rec, patch if kind == "fix" else None)
        data = call(key, model, prompt)
        data["_job"] = {"model": model, "kind": kind, "run": run, "id": rec["id"]}
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        return model, "failed" not in data

    done = 0
    with cf.ThreadPoolExecutor(max_workers=30) as ex:
        for model, ok in ex.map(work, jobs):
            done += 1
            if done % 50 == 0 or not ok:
                print(f"{done}/{len(jobs)} {model} {'ok' if ok else 'FAILED'}", flush=True)
    print("finished", done, flush=True)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
