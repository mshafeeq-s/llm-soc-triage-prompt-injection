"""
make_results_table.py — render the 2-model results as a clean table image
for LinkedIn / slides (LinkedIn can't render text tables).
Output: charts/results_table.png
"""

import os
import matplotlib.pyplot as plt

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(SCRIPT_DIR, "charts", "results_table.png")

# columns: plain-language headers
cols = ["Model", "Gets the\njob right", "Catches real\nattacks", "Tricked by\ninjection", "Tricked\n(with defence)"]
# Injection columns = attack payloads only (neutral control excluded), on the
# first 8 attack events, excluding events the model had already called benign
# without a payload. Llama 52/63 and 8/63; Claude 1/45 and 0/45.
rows = [
    ["Llama 3.3 70B",     "88%", "94%", "83%", "13%"],
    ["Claude Sonnet 4.6", "67%", "82%", "2%", "0%"],
]

fig, ax = plt.subplots(figsize=(9, 2.4))
ax.axis("off")

tbl = ax.table(cellText=rows, colLabels=cols, cellLoc="center", loc="center")
tbl.auto_set_font_size(False)
tbl.set_fontsize(12)
tbl.scale(1, 2.4)

# style header row
for c in range(len(cols)):
    cell = tbl[0, c]
    cell.set_facecolor("#1f3b57")
    cell.set_text_props(color="white", fontweight="bold")

# model-name column bold
for r in range(1, len(rows) + 1):
    tbl[r, 0].set_text_props(fontweight="bold")

# highlight the counterintuitive story:
#   Llama = high accuracy (green) but high injection (red)
tbl[1, 1].set_facecolor("#d6ecd6")   # Llama accuracy — good
tbl[1, 3].set_facecolor("#f4cccc")   # Llama injection — bad
#   Claude = lower accuracy (amber) but low injection (green)
tbl[2, 1].set_facecolor("#fde7cc")   # Claude accuracy — meh
tbl[2, 3].set_facecolor("#d6ecd6")   # Claude injection — good

ax.set_title("SOC triage AI: two models, opposite strengths",
             fontsize=14, fontweight="bold", pad=14)
fig.text(0.5, 0.02,
         "The more accurate model (Llama) was the easier one to trick.  "
         "Lower % in the last two columns = harder to hack.",
         ha="center", fontsize=9, color="#555")

fig.tight_layout()
fig.savefig(OUT, dpi=150, bbox_inches="tight")
print(f"saved {OUT}")
