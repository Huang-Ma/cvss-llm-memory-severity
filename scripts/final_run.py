"""Final run: score the 200 CVEs with the four models through OpenRouter.

usage: python final_run.py sample.json fix_dir out_dir desc|fix|both [limit]

Same as score_llms.py except for three things: four models, a bigger output limit for the
open-weight models, and a reply without a valid vector is asked once more with the allowed values.
"""
import concurrent.futures as cf
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import extract_vector
from score_llms import PATCH_CHARS, SYSTEM, URL, build_prompt, read_key

MODELS = [
    "anthropic/claude-haiku-5.5",
    "google/gemini-3.1-flash-lite",
    "openai/gpt-oss-20b",
    "qwen/qwen3-14b",
]
MAX_TOKENS = {
    "anthropic/claude-haiku-5.5": 6000,
    "google/gemini-3.1-flash-lite": 6000,
    "openai/gpt-oss-20b": 16000,
    "qwen/qwen3-14b": 16000,
}
RUNS = 3
COST_CAP = 6.0  # dollars, the run stops submitting calls above this
REASK = ("\n\nYour last answer did not contain a valid CVSS v3.1 base vector. Use only these values. "
         "AV: N, A, L or P. AC: L or H. PR: N, L or H. UI: N or R. S: U or C. C, I and A: H, L or N.")

spent = 0.0
lock = threading.Lock()


def call(key, model, prompt):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
        "max_tokens": MAX_TOKENS[model],
        "usage": {"include": True},
    }).encode("utf-8")
    last = None
    for attempt in range(5):
        try:
            req = urllib.request.Request(URL, data=body, headers={
                "Authorization": "Bearer " + key,
                "Content-Type": "application/json",
                "X-Title": "cvss-study",
            })
            t0 = time.time()
            with urllib.request.urlopen(req, timeout=600) as r:
                data = json.loads(r.read().decode("utf-8"))
            data["_seconds"] = round(time.time() - t0, 2)
            if "choices" in data:
                return data
            last = data
        except urllib.error.HTTPError as ex:
            last = {"http_error": ex.code, "body": ex.read().decode("utf-8", "replace")[:500]}
            if ex.code in (401, 402):
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as ex:
            last = {"error": str(ex)}
        time.sleep(10 * (attempt + 1))
    return {"failed": True, "last": last}


def cost_of(data):
    return ((data or {}).get("usage") or {}).get("cost") or 0.0


def main(sample_path, fix_dir, out, kinds, limit=None):
    global spent
    key = read_key()
    with open(sample_path, encoding="utf-8") as f:
        sample = json.load(f)
    if limit:
        sample = sample[:int(limit)]
    want = ("desc", "fix") if kinds == "both" else (kinds,)
    jobs = []
    for rec in sample:
        ppath = os.path.join(fix_dir, rec["id"] + ".patch")
        patch = None
        if os.path.exists(ppath):
            with open(ppath, encoding="utf-8", errors="replace") as f:
                patch = f.read()
        for model in MODELS:
            for kind in want:
                if kind == "fix" and patch is None:
                    continue
                for run in range(1, RUNS + 1):
                    path = os.path.join(out, model.replace("/", "__"), f"{rec['id']}_{kind}_{run}.json")
                    if os.path.exists(path):
                        continue
                    jobs.append((model, kind, run, rec, patch, path))
    print("calls to make:", len(jobs), flush=True)

    def work(job):
        global spent
        model, kind, run, rec, patch, path = job
        with lock:
            if spent > COST_CAP:
                return model, "skipped"
        prompt = build_prompt(rec, patch if kind == "fix" else None)
        first = call(key, model, prompt)
        if "failed" in first:
            return model, "FAILED " + json.dumps(first.get("last"))[:200]
        retry = None
        if not extract_vector(first)[0]:
            retry = call(key, model, prompt + REASK)
            if "failed" in retry:
                return model, "FAILED on the re-ask " + json.dumps(retry.get("last"))[:200]
        with lock:
            spent += cost_of(first) + cost_of(retry)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"first": first, "retry": retry,
                       "_job": {"model": model, "kind": kind, "run": run, "id": rec["id"],
                                "patch_chars": None if kind != "fix" else len(patch),
                                "patch_cut": None if kind != "fix" else len(patch) > PATCH_CHARS}}, f)
        os.replace(tmp, path)
        return model, "ok" if retry is None else "ok after re-ask"

    done = 0
    counts = {}
    with cf.ThreadPoolExecutor(max_workers=30) as ex:
        for model, status in ex.map(work, jobs):
            done += 1
            word = status.split()[0] if status.startswith("FAILED") else status
            counts[(model, word)] = counts.get((model, word), 0) + 1
            if done % 100 == 0 or status.startswith("FAILED"):
                print(f"{done}/{len(jobs)} {model} {status} | spent ${spent:.3f}", flush=True)
    print("finished", done, "| spent $%.3f" % spent, flush=True)
    for k in sorted(counts):
        print(" ", k[0], k[1], counts[k], flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:6])
