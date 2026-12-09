"""One test call per model to check the key, the model IDs and the parsing."""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cvss31
import score_llms as s

DESC = ("A heap-based buffer overflow in the image decoder of ExampleView 2.1 allows a remote attacker "
        "to execute arbitrary code by convincing a user to open a crafted PNG file.")


def extract(data):
    msg = data["choices"][0]["message"]
    text = msg.get("content") or ""
    m = re.search(r"\{.*\}", text, re.S)
    vec = None
    if m:
        try:
            vec = json.loads(m.group(0)).get("vector")
        except json.JSONDecodeError:
            pass
    if not vec:
        vm = cvss31.VECTOR_RE.search(text.upper())
        vec = vm.group(0) if vm else None
    return text, vec


key = s.read_key()
for model in s.MODELS:
    data = s.call(key, model, s.TASK.format(desc=DESC, fix=""))
    if "failed" in data:
        print(model, "FAILED", str(data)[:300])
        continue
    text, vec = extract(data)
    u = data.get("usage", {})
    print(f"{model}: vector={vec} valid={bool(cvss31.parse(vec))} "
          f"tokens in/out={u.get('prompt_tokens')}/{u.get('completion_tokens')} "
          f"cost=${u.get('cost')} t={data['_seconds']}s")
