"""Write the LaTeX tables into the report, between the % BEGIN name and % END name lines.

usage: python final_tables.py summary.json report.tex
"""
import json
import re
import sys

M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
NAMES = {"AV": "Attack Vector", "AC": "Attack Complexity", "PR": "Privileges Required", "UI": "User Interaction",
         "S": "Scope", "C": "Confidentiality", "I": "Integrity", "A": "Availability"}
MODELS = [("anthropic/claude-haiku-5.5", "Claude Haiku 5.5"), ("google/gemini-3.1-flash-lite", "Gemini 3.1 Flash Lite"),
          ("openai/gpt-oss-20b", "gpt-oss-20b"), ("qwen/qwen3-14b", "Qwen3-14B")]
END = r" \\"


def pc(s):
    return f"{100 * s['mean']:.1f}"


def pci(s):
    return f"{100 * s['mean']:.1f} [{100 * s['ci'][0]:.1f}, {100 * s['ci'][1]:.1f}]"


def signed(x, digits=2):
    return f"${'+' if x >= 0 else '-'}{abs(x):.{digits}f}$"


def spci(s):
    lo, hi = 100 * s["ci"][0], 100 * s["ci"][1]
    return f"{signed(100 * s['mean'], 1)} [{signed(lo, 1)}, {signed(hi, 1)}]"


def wrap(env, caption, label, spec, head, rows):
    return "\n".join([rf"\begin{{{env}}}[t]", rf"\caption{{{caption}}}", rf"\label{{{label}}}",
                      rf"\begin{{tabular}}{{{spec}}}", r"\toprule"] + head + [r"\midrule"] + rows
                     + [r"\bottomrule", r"\end{tabular}", rf"\end{{{env}}}"])


def tab_metrics(S):
    pool, samp, mods = S["vendor_pool"], S["vendor_sample"], S["all_models"]["desc_all"]
    rows = []
    for k in M:
        rows.append(f"{NAMES[k]} & {pc(pool['m_' + k])}\\% & {pool['kappa_' + k]:.2f} & {pc(samp['m_' + k])}\\% & "
                    f"{pc(mods['m_' + k])}\\%" + END)
    rows.append(f"Severity band & {pc(pool['band_nvd'])}\\% & {pool['kappa_band_nvd']['mean']:.2f} & "
                f"{pc(samp['band_nvd'])}\\% & {pc(mods['band_nvd'])}\\%" + END)
    rows.append(f"Full vector & {pc(pool['vec_nvd'])}\\% & & {pc(samp['vec_nvd'])}\\% & {pc(mods['vec_nvd'])}\\%" + END)
    caption = ("Agreement with NVD's vector. The vendor columns compare the vendor's vector with NVD's on the "
               "2,549-CVE pool and on the 200-CVE sample. The models column averages the four models with prompt D "
               "on the sample.")
    head = [r" & \multicolumn{2}{c}{Vendor, pool} & Vendor, & Models," + END,
            r"Measure & Agree & Kappa & sample & sample" + END]
    return wrap("table", caption, "tab:metrics", "lcccc", head, rows)


def tab_hand(S):
    H = S["hand_scored"]
    am = H["all_models"]
    rows = [
        f"Rater and rater & {pci(H['rater_pairs']['band'])} & {pci(H['rater_pairs']['vector'])}" + END,
        f"Rater and NVD & {pci(H['rater_vs_nvd']['band'])} & {pci(H['rater_vs_nvd']['vector'])}" + END,
        f"Rater and vendor & {pci(H['rater_vs_vendor']['band'])} & {pci(H['rater_vs_vendor']['vector'])}" + END,
        f"Vendor and NVD & {pci(H['vendor_vs_nvd']['band'])} & {pci(H['vendor_vs_nvd']['vector'])}" + END,
        r"\midrule",
        f"Model and NVD & {pci(am['vs_nvd_band'])} & {pci(am['vs_nvd_vector'])}" + END,
        f"Model and rater & {pci(am['vs_raters_band'])} & {pci(am['vs_raters_vector'])}" + END,
    ]
    caption = (r"Agreement on the 20 hand-scored CVEs in percent, with 95\% intervals. Rater rows average the four of "
               "us, and model rows average the four models with prompt D.")
    return wrap("table", caption, "tab:hand", "lcc", [r"Comparison & Band & Full vector" + END], rows)


def tab_main(S):
    def row(name, s):
        return (f"{name} & {pc(s['valid'])} & {pci(s['band_nvd'])} & {pc(s['vec_nvd'])} & {pc(s['band_vendor'])} & "
                f"{signed(s['diff_nvd']['mean'])} & {pc(s['above_nvd'])} & {pc(s['below_nvd'])} & {pc(s['maj_band_nvd'])} & "
                f"{pc(s['stable_vec'])} & {pc(s['stable_band'])} & {pc(s['under'])}" + END)

    rows = [row(name, S["models"][f"{mid}|desc_all"]) for mid, name in MODELS]
    rows.append(r"\midrule")
    rows.append(row("Four-model average", S["all_models"]["desc_all"]))
    v = S["vendor_sample"]
    rows.append(f"Vendor & & {pci(v['band_nvd'])} & {pc(v['vec_nvd'])} & & {signed(v['diff_nvd']['mean'])} & "
                f"{pc(v['above_nvd'])} & {pc(v['below_nvd'])} & & & &" + END)
    caption = ("Results on the 200-CVE sample with the description-only prompt. Values are percentages averaged over "
               r"the three runs, and the bracket is the 95\% interval. Mean diff is the average base score minus NVD's. "
               "Majority band is the band agreement of the majority vector with NVD. Same vector and same band are the "
               "shares of CVEs with identical answers in all three runs. Serious is the share of runs that rate a CVE "
               f"Medium or lower among the {S['sample']['serious']} CVEs that both the vendor and NVD rate High or "
               "Critical. The vendor row compares the vendor's vector with NVD's.")
    head = [r" & & Band & Vector & Band & Mean & Above & Below & Majority & Same & Same &" + END,
            r"Model & Valid & vs NVD & vs NVD & vs vendor & diff & NVD & NVD & band & vector & band & Serious" + END]
    return wrap("table*", caption, "tab:main", "lrcrrrrrrrrr", head, rows)


def tab_fix(S):
    rows = []
    for mid, name in MODELS:
        d, f = S["models"][f"{mid}|desc_fix"], S["models"][f"{mid}|fix_fix"]
        ch = S["models"][f"{mid}|fix_minus_desc"]["band_nvd"]
        rows.append(f"{name} & {pc(d['band_nvd'])} & {pc(f['band_nvd'])} & {spci(ch)}" + END)
    a = S["all_models"]
    rows.append(r"\midrule")
    rows.append(f"Four-model average & {pc(a['desc_fix']['band_nvd'])} & {pc(a['fix_fix']['band_nvd'])} & "
                f"{spci(a['fix_minus_desc']['band_nvd'])}" + END)
    for label, text in (("fix_uncut", "Diff not cut"), ("fix_cut", "Diff cut")):
        c = a[label]
        rows.append(f"{text}, {c['n']} CVEs & {pc(c['desc_band_nvd'])} & {pc(c['band_nvd'])} & {spci(c['change'])}" + END)
    caption = (f"Band agreement with NVD in percent on the {S['sample']['fix']} CVEs with a fix commit. The change is "
               r"D+F minus D with its 95\% interval. The last two rows average the four models.")
    return wrap("table", caption, "tab:fix", "lrrc", [r"Model & D & D+F & Change" + END], rows)


def tab_split(S):
    C = dict(S["by_cna"])
    for y, c in S["sample_by_year"].items():
        C["year:" + y] = c
    rows = []
    for key, text in (("fix", "Fix commit"), ("nofix", "No fix commit"), (None, None),
                      ("vuldb", "VulDB"), ("other", "Other CNAs"),
                      ("other_fix", "Other, fix commit"), ("other_nofix", "Other, no fix commit"), (None, None),
                      ("group:Out-of-bounds write", "Out-of-bounds write"), ("group:Out-of-bounds read", "Out-of-bounds read"),
                      ("group:Use after free", "Use after free"), ("group:Buffer overflow", "Buffer overflow"),
                      ("group:NULL pointer dereference", "NULL dereference"), (None, None),
                      ("year:2023", "Published 2023"), ("year:2024", "Published 2024"), ("year:2025", "Published 2025")):
        if key is None:
            rows.append(r"\midrule")
            continue
        c = C[key]
        rows.append(f"{text} & {c['n']} & {pc(c['vendor_band_nvd'])} & {pc(c['models_band_nvd'])} & "
                    f"{spci(c['models_minus_vendor'])}" + END)
    caption = ("Band agreement with NVD in percent on parts of the sample, for the vendor and for the four-model "
               r"average with prompt D. The difference is models minus vendor with its 95\% interval.")
    body = wrap("table", caption, "tab:split", "lrrrc", [r"CVEs & $n$ & Vendor & Models & Difference" + END], rows)
    return body.replace(r"\begin{tabular}", "\\small\\setlength{\\tabcolsep}{3.5pt}\n\\begin{tabular}")


def tab_examples(S):
    E = S["hand_scored"]["examples"]
    order = ["H01", "H10", "H13"]

    def cell(x):
        return f"{x[0]:.1f} {x[1]}"

    rows = ["Vendor & " + " & ".join(cell(E[c]["vendor"]) for c in order) + END,
            "NVD & " + " & ".join(cell(E[c]["nvd"]) for c in order) + END, r"\midrule"]
    for i in range(4):
        rows.append(f"Rater {i + 1} & " + " & ".join(cell(E[c]["raters"][i]) for c in order) + END)
    rows.append(r"\midrule")
    for mid, name in MODELS:
        rows.append(f"{name} & " + " & ".join(cell(E[c]["models"][mid]["majority"]) for c in order) + END)
    caption = ("Base score and severity band for the three example CVEs. Model rows show the majority vector with "
               "prompt D.")
    head = [r"Scorer & jq & WLAN & FreeRDP" + END]
    body = wrap("table", caption, "tab:examples", "llll", head, rows)
    return body.replace(r"\begin{tabular}", "\\small\\setlength{\\tabcolsep}{3.5pt}\n\\begin{tabular}")


def tab_hand_metrics(S):
    H = S["hand_scored"]
    am = H["all_models"]
    rows = []
    for k in M:
        rows.append(f"{NAMES[k]} & {pc(H['rater_pairs']['m_' + k])} & {pc(am['vs_raters_m_' + k])} & "
                    f"{pc(H['rater_vs_nvd']['m_' + k])} & {pc(am['vs_nvd_m_' + k])}" + END)
    caption = ("Agreement on each metric for the 20 hand-scored CVEs in percent. Rater columns average the four of "
               "us, and model columns average the four models with prompt D.")
    head = [r" & Rater and & Model and & Rater and & Model and" + END, r"Metric & rater & rater & NVD & NVD" + END]
    body = wrap("table", caption, "tab:handmetrics", "lrrrr", head, rows)
    return body.replace(r"\begin{tabular}", "\\small\\setlength{\\tabcolsep}{3.5pt}\n\\begin{tabular}")


def main(summary_path, tex_path):
    S = json.load(open(summary_path, encoding="utf-8"))
    tex = open(tex_path, encoding="utf-8").read()
    for name, fn in (("tab_metrics", tab_metrics), ("tab_hand", tab_hand), ("tab_main", tab_main), ("tab_fix", tab_fix),
                     ("tab_split", tab_split), ("tab_examples", tab_examples), ("tab_hand_metrics", tab_hand_metrics)):
        pat = re.compile(rf"(% BEGIN {name}\n).*?(% END {name}\n)", re.S)
        if len(pat.findall(tex)) != 1:
            sys.exit(f"markers for {name} not found once")
        tex = pat.sub(lambda m, body=fn(S): m.group(1) + body + "\n" + m.group(2), tex)
    with open(tex_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(tex)
    print("tables written")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
