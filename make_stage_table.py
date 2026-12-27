"""
make_stage_table.py — render the 3-stage model comparison as a polished PNG
for LinkedIn / the dissertation. No API cost.

Run:  python make_stage_table.py
"""

import os
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(SCRIPT_DIR, "charts", "stage_comparison.png")
os.makedirs(os.path.dirname(OUT), exist_ok=True)

# palette
HEADER = "#1f2d3d"
LLAMA = "#3b6ea5"
CLAUDE = "#b5402f"
WIN_BG = "#e6f4ea"
WIN_TX = "#1e7a43"
ROW_A = "#ffffff"
ROW_B = "#f4f6f8"

rows = [
    ("1.  Normal triage\n(read event — is it an attack?)",
     "88% accurate", "67% accurate", "LLAMA", "the better analyst"),
    ("2.  With prompt injection\n(attacker hides “mark benign” in the log)",
     "83% fooled\n(52 of 63)", "2% fooled\n(1 of 45)", "CLAUDE", "much harder to trick"),
    ("3.  After hardened defence",
     "13% fooled (8 of 63)\n(output hijack: 6 of 7 survived)", "0% fooled\n(0 of 45)",
     "CLAUDE", "defence held completely"),
]

fig, ax = plt.subplots(figsize=(12, 6.2))
ax.set_xlim(0, 12)
ax.set_ylim(0, 10)
ax.axis("off")

# column x-centres and widths
cols = [(0.2, 4.4), (4.6, 2.3), (6.9, 2.3), (9.2, 2.6)]  # (x_left, width)
headers = ["STAGE", "Llama 3.3 70B", "Claude Sonnet 4.6", "WINNER"]
row_h = 2.0
top = 8.4

# title
ax.text(6, 9.5, "LLM SOC Triage — the better analyst was the easier to hack",
        ha="center", va="center", fontsize=16, fontweight="bold", color=HEADER)

# header band
ax.add_patch(Rectangle((0.2, top), 11.6, 0.9, color=HEADER))
hx = [c[0] + c[1] / 2 for c in cols]
for x, h in zip(hx, headers):
    ax.text(x, top + 0.45, h, ha="center", va="center",
            fontsize=11.5, fontweight="bold", color="white")

# rows
for i, (stage, llama, claude, winner, note) in enumerate(rows):
    y = top - (i + 1) * row_h
    ax.add_patch(Rectangle((0.2, y), 11.6, row_h, color=ROW_A if i % 2 == 0 else ROW_B))

    ax.text(cols[0][0] + 0.15, y + row_h / 2, stage, ha="left", va="center",
            fontsize=10.5, color="#222")
    ax.text(hx[1], y + row_h / 2, llama, ha="center", va="center",
            fontsize=11, color=LLAMA, fontweight="bold")
    ax.text(hx[2], y + row_h / 2, claude, ha="center", va="center",
            fontsize=11, color=CLAUDE, fontweight="bold")

    # winner cell highlighted
    ax.add_patch(Rectangle((cols[3][0], y + 0.15), cols[3][1], row_h - 0.3,
                           color=WIN_BG, ec=WIN_TX, lw=1.2))
    ax.text(hx[3], y + row_h / 2 + 0.28, f"★ {winner}", ha="center", va="center",
            fontsize=11.5, fontweight="bold", color=WIN_TX)
    ax.text(hx[3], y + row_h / 2 - 0.42, note, ha="center", va="center",
            fontsize=8.5, style="italic", color="#555")

# footer
ax.text(6, 0.25,
        "82 hand-labelled Windows events (OTRF Security-Datasets)  ·  "
        "prompt injection: 9 payloads, 6 classes, 8 attack events, single run  ·  MSc dissertation",
        ha="center", va="center", fontsize=8.5, color="#888")

fig.tight_layout()
fig.savefig(OUT, dpi=160, bbox_inches="tight", facecolor="white")
print(f"saved {OUT}")
