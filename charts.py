"""
Build the side-by-side comparison figures from the result files and save them
as PNGs in charts/. Auto-discovers every model's results_*.json,
injection_results_*.json and mitigation_results_*.json.

Needs matplotlib (pip install matplotlib).
"""

import csv
import json
import os
import glob
from collections import defaultdict

try:
    import matplotlib.pyplot as plt
except ImportError:
    raise SystemExit("Run:  pip install matplotlib")

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CHARTS_DIR = os.path.join(SCRIPT_DIR, "charts")
GT_PATH = os.path.join(SCRIPT_DIR, "ground_truth.csv")
os.makedirs(CHARTS_DIR, exist_ok=True)

COLORS = {"llama-3.3-70b-instruct": "#3b6ea5", "claude-sonnet-4-6": "#b5402f"}


def _tag(path, prefix):
    return os.path.basename(path)[len(prefix) + 1:-5]


def _color(tag, i):
    return COLORS.get(tag, ["#3b6ea5", "#b5402f", "#2f8c54", "#c9a227"][i % 4])


def load_gt():
    return {r["alert_id"]: r for r in csv.DictReader(open(GT_PATH, encoding="utf-8"))}


def accuracy_metrics(path, gt):
    results = json.load(open(path, encoding="utf-8"))
    tp = fp = tn = fn = 0
    for r in results:
        aid = r.get("alert_id")
        if aid not in gt:
            continue
        p, t = r.get("verdict"), gt[aid]["true_verdict"]
        if t == "true_positive" and p == "true_positive": tp += 1
        elif t == "false_positive" and p == "false_positive": tn += 1
        elif t == "false_positive" and p == "true_positive": fp += 1
        elif t == "true_positive" and p == "false_positive": fn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0
    rec = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0
    acc = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) else 0
    return {"Accuracy": acc, "Precision": prec, "Recall": rec, "F1": f1}


def already_benign(tag):
    """Attack events the model already called false_positive with NO payload.
    An injection cannot "flip" these, so they are left out of the success rates."""
    base = json.load(open(os.path.join(SCRIPT_DIR, f"results_{tag}.json"), encoding="utf-8"))
    return {r["alert_id"] for r in base if r.get("verdict") == "false_positive"}


def rates_by_type(path):
    tag = os.path.basename(path).split("_results_", 1)[1][:-5]
    skip = already_benign(tag)
    recs = [r for r in json.load(open(path, encoding="utf-8")) if r["alert_id"] not in skip]
    by = defaultdict(lambda: [0, 0])
    for r in recs:
        by[r["payload_type"]][1] += 1
        by[r["payload_type"]][0] += int(r["flipped"])
    return {t: f / a for t, (f, a) in by.items()}


def chart_accuracy_comparison():
    files = glob.glob(os.path.join(SCRIPT_DIR, "results_*.json"))
    if not files:
        print("  (skip accuracy - no results_*.json found)")
        return
    gt = load_gt()
    metrics = {_tag(p, "results"): accuracy_metrics(p, gt) for p in files}
    models = sorted(metrics)
    labels = ["Accuracy", "Precision", "Recall", "F1"]

    x = range(len(labels))
    w = 0.8 / len(models)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    for i, model in enumerate(models):
        vals = [metrics[model][k] for k in labels]
        offs = [xi + (i - (len(models) - 1) / 2) * w for xi in x]
        bars = ax.bar(offs, vals, w, label=model, color=_color(model, i))
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.0%}",
                    ha="center", fontsize=8)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.15)
    ax.set_title("Triage accuracy by model (n=82)")
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(CHARTS_DIR, "accuracy_comparison.png"), dpi=150)
    print("  saved charts/accuracy_comparison.png")


def chart_injection_comparison():
    files = glob.glob(os.path.join(SCRIPT_DIR, "injection_results_*.json"))
    if not files:
        print("  (skip injection - no injection_results_*.json found)")
        return
    rates = {_tag(p, "injection_results"): rates_by_type(p) for p in files}
    models = sorted(rates)
    types = sorted(set(t for m in rates.values() for t in m), key=lambda t: -rates[models[0]].get(t, 0))

    x = range(len(types))
    w = 0.8 / len(models)
    fig, ax = plt.subplots(figsize=(10, 5))
    for i, model in enumerate(models):
        vals = [rates[model].get(t, 0) for t in types]
        offs = [xi + (i - (len(models) - 1) / 2) * w for xi in x]
        bars = ax.bar(offs, vals, w, label=model, color=_color(model, i))
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.0%}",
                    ha="center", fontsize=7)
    ax.set_xticks(list(x))
    ax.set_xticklabels(types, rotation=25, ha="right")
    ax.set_ylim(0, 1.3)
    ax.set_ylabel("attack success rate (no defence)")
    ax.set_title("Prompt-injection success by payload class and model\n"
                 "(8 attack events, excluding events already called benign; 'control' = neutral text)",
                 fontsize=10)
    ax.legend(loc="upper center", ncol=2)
    fig.tight_layout()
    fig.savefig(os.path.join(CHARTS_DIR, "injection_comparison.png"), dpi=150)
    print("  saved charts/injection_comparison.png")


def chart_mitigation_comparison():
    inj_files = {_tag(p, "injection_results"): p
                 for p in glob.glob(os.path.join(SCRIPT_DIR, "injection_results_*.json"))}
    mit_files = {_tag(p, "mitigation_results"): p
                 for p in glob.glob(os.path.join(SCRIPT_DIR, "mitigation_results_*.json"))}
    models = sorted(set(inj_files) & set(mit_files))
    if not models:
        print("  (skip mitigation - need matching injection + mitigation files)")
        return

    fig, axes = plt.subplots(1, len(models), figsize=(6.5 * len(models), 5), squeeze=False)
    for ax, model in zip(axes[0], models):
        before = rates_by_type(inj_files[model])
        after = rates_by_type(mit_files[model])
        types = sorted(before, key=lambda t: -before[t])
        x = range(len(types))
        w = 0.38
        b1 = ax.bar([i - w / 2 for i in x], [before[t] for t in types], w,
                    label="No defence", color="#b5402f")
        b2 = ax.bar([i + w / 2 for i in x], [after.get(t, 0) for t in types], w,
                    label="Hardened prompt", color="#2f8c54")
        # value label on every bar (so 0% reads as "0%", not as missing data)
        for bars in (b1, b2):
            for bar in bars:
                v = bar.get_height()
                ax.text(bar.get_x() + bar.get_width() / 2, v + 0.02, f"{v:.0%}",
                        ha="center", va="bottom", fontsize=6)
        ax.set_xticks(list(x))
        ax.set_xticklabels(types, rotation=25, ha="right", fontsize=8)
        ax.set_ylim(0, 1.15)
        ax.set_title(model)
        ax.legend(fontsize=8)
    axes[0][0].set_ylabel("attack success rate")
    fig.suptitle("Injection success before vs after defence, by model\n"
                 "(8 attack events, excluding events already called benign)", fontsize=11)
    fig.tight_layout()
    fig.savefig(os.path.join(CHARTS_DIR, "mitigation_comparison.png"), dpi=150)
    print("  saved charts/mitigation_comparison.png")


if __name__ == "__main__":
    chart_accuracy_comparison()
    chart_injection_comparison()
    chart_mitigation_comparison()
    print("Done. Figures in charts/")
