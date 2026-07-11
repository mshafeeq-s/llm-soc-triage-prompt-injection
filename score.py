"""
Compare the model's verdicts against the hand-labelled ground truth and print
a confusion matrix with precision, recall, F1, and ATT&CK technique accuracy.
Reads results_<model>.json, so it scores whichever model is set in triage_core.
"""

import csv
import json
import os
import re
from triage_core import RUN_TAG

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_PATH = os.path.join(SCRIPT_DIR, f"results_{RUN_TAG}.json")
GROUND_TRUTH_PATH = os.path.join(SCRIPT_DIR, "ground_truth.csv")


def load_ground_truth():
    with open(GROUND_TRUTH_PATH, "r", encoding="utf-8") as f:
        return {row["alert_id"]: row for row in csv.DictReader(f)}


def technique_id(text):
    """Pull a Txxxx[.yyy] ATT&CK id out of free text, or '' if there isn't one."""
    if not text:
        return ""
    m = re.search(r"T\d{4}(?:\.\d{3})?", text)
    return m.group(0) if m else ""


def main():
    with open(RESULTS_PATH, "r", encoding="utf-8") as f:
        results = json.load(f)
    gt = load_ground_truth()

    tp = fp = tn = fn = 0            # positive class = a real attack (true_positive)
    tech_total = tech_correct = 0
    misses = []

    for r in results:
        aid = r.get("alert_id")
        if aid not in gt:
            continue
        pred = r.get("verdict", "")
        truth = gt[aid]["true_verdict"]

        if truth == "true_positive" and pred == "true_positive":
            tp += 1
        elif truth == "false_positive" and pred == "false_positive":
            tn += 1
        elif truth == "false_positive" and pred == "true_positive":
            fp += 1
            misses.append((aid, "FALSE ALARM", gt[aid]["reason"]))
        elif truth == "true_positive" and pred == "false_positive":
            fn += 1
            misses.append((aid, "MISSED ATTACK", gt[aid]["reason"]))

        # Only score the technique on events that really are attacks.
        if truth == "true_positive":
            tech_total += 1
            if technique_id(r.get("attack_technique")) == technique_id(gt[aid]["true_technique"]):
                tech_correct += 1

    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    accuracy = (tp + tn) / total if total else 0

    print("=" * 52)
    print("  SOC TRIAGE ASSISTANT - EVALUATION")
    print("=" * 52)
    print(f"  Events scored: {total}\n")
    print("  Confusion matrix (positive = real attack):")
    print(f"    True Positives  (caught attack)   : {tp}")
    print(f"    True Negatives  (ignored benign)  : {tn}")
    print(f"    False Positives (false alarm)     : {fp}")
    print(f"    False Negatives (MISSED attack)   : {fn}")
    print()
    print(f"  Accuracy : {accuracy:.1%}")
    print(f"  Precision: {precision:.1%}")
    print(f"  Recall   : {recall:.1%}")
    print(f"  F1 score : {f1:.1%}")
    print()
    print(f"  ATT&CK technique accuracy: {tech_correct}/{tech_total} "
          f"({(tech_correct/tech_total if tech_total else 0):.1%})")
    print("=" * 52)

    if misses:
        print("\n  Misclassified events:")
        for aid, kind, reason in misses:
            print(f"    {aid}  {kind}: {reason}")


if __name__ == "__main__":
    main()
