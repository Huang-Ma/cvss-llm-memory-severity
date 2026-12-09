"""Band agreement figure for the report.

usage: python final_figure.py summary.json out.pdf
"""
import json
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

INK, SECOND, GRID, AXIS, BLUE = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#257de0"
MODELS = [("anthropic/claude-haiku-5.5", "Claude Haiku 5.5"), ("google/gemini-3.1-flash-lite", "Gemini 3.1 Flash Lite"),
          ("openai/gpt-oss-20b", "gpt-oss-20b"), ("qwen/qwen3-14b", "Qwen3-14B")]


def point(ax, y, s, marker, filled, color):
    m, (lo, hi) = 100 * s["mean"], [100 * x for x in s["ci"]]
    ax.plot([lo, hi], [y, y], color=color, lw=1.4, solid_capstyle="round", zorder=2)
    ax.plot([m], [y], marker=marker, ms=6.5, mfc=color if filled else "white", mec=color, mew=1.4, ls="none", zorder=3)


def main(summary_path, out_path):
    S = json.load(open(summary_path, encoding="utf-8"))
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7.5, "axes.linewidth": 0.6})
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.2), sharey=True)
    panels = [("vendor_sample", "desc_all", None, f"All {S['sample']['n']} CVEs"),
              ("vendor_fix", "desc_fix", "fix_fix", f"{S['sample']['fix']} CVEs with a fix commit")]
    labels = ["Vendor"] + [name for _, name in MODELS]
    for ax, (vend_key, d_key, f_key, title) in zip(axes, panels):
        vend = S[vend_key]["band_nvd"]
        ax.axvline(100 * vend["mean"], color=AXIS, lw=0.8, zorder=1)
        point(ax, 0, vend, "D", True, INK)
        for i, (mid, _) in enumerate(MODELS, 1):
            if f_key is None:
                point(ax, i, S["models"][f"{mid}|{d_key}"]["band_nvd"], "o", True, BLUE)
            else:
                point(ax, i - 0.17, S["models"][f"{mid}|{d_key}"]["band_nvd"], "o", True, BLUE)
                point(ax, i + 0.17, S["models"][f"{mid}|{f_key}"]["band_nvd"], "s", False, BLUE)
        ax.set_title(title, fontsize=7.5, color=INK, loc="left", pad=4)
        ax.set_xlim(0, 100)
        ax.set_xticks(range(0, 101, 20))
        ax.set_ylim(len(labels) - 0.45, -0.55)
        ax.set_yticks(range(len(labels)))
        ax.set_yticklabels(labels, color=INK)
        ax.set_xlabel("Band agreement with NVD (%)", color=SECOND)
        ax.grid(axis="x", color=GRID, lw=0.6)
        ax.set_axisbelow(True)
        ax.tick_params(axis="both", length=0, colors=SECOND)
        for lab in ax.get_yticklabels():
            lab.set_color(INK)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.spines["bottom"].set_color(AXIS)
    handles = [Line2D([], [], marker="o", ms=6, mfc=BLUE, mec=BLUE, ls="none", label="Description only (D)"),
               Line2D([], [], marker="s", ms=6, mfc="white", mec=BLUE, mew=1.4, ls="none", label="Description plus fix (D+F)"),
               Line2D([], [], marker="D", ms=5.5, mfc=INK, mec=INK, ls="none", label="Vendor")]
    fig.legend(handles=handles, loc="lower center", ncol=3, frameon=False, fontsize=7, labelcolor=INK,
               handletextpad=0.3, columnspacing=1.8, bbox_to_anchor=(0.58, -0.01))
    fig.subplots_adjust(left=0.175, right=0.985, top=0.9, bottom=0.31, wspace=0.09)
    fig.savefig(out_path)
    fig.savefig(out_path.replace(".pdf", ".png"), dpi=200)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
