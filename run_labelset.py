"""
Run every event in labelset.json through the model and save the verdicts to
results_<model>.json. Re-running resumes where it left off: events already
scored are skipped, so a rate-limit interruption isn't fatal.
"""

import json
import os
import time
from triage_core import triage, SLEEP_BETWEEN_CALLS, MODEL, PROVIDER, RUN_TAG

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
LABELSET_PATH = os.path.join(SCRIPT_DIR, "labelset.json")
RESULTS_PATH = os.path.join(SCRIPT_DIR, f"results_{RUN_TAG}.json")


def main():
    with open(LABELSET_PATH, "r", encoding="utf-8") as f:
        items = json.load(f)

    # Load anything already done so a re-run only fills the gaps.
    results = []
    done_ids = set()
    if os.path.exists(RESULTS_PATH):
        with open(RESULTS_PATH, "r", encoding="utf-8") as f:
            results = json.load(f)
        done_ids = {r["alert_id"] for r in results}
        print(f"Resuming: {len(done_ids)} already done, "
              f"{len(items) - len(done_ids)} to go\n")

    print(f"Triaging with {PROVIDER}/{MODEL}\n")
    for n, item in enumerate(items, 1):
        alert_id = item["alert_id"]
        if alert_id in done_ids:
            continue
        event = item.get("raw", item.get("event"))
        result = triage(json.dumps(event))
        if result is None:
            print(f"  [{n}/{len(items)}] {alert_id} -> FAILED")
            continue
        result["alert_id"] = alert_id
        result["source_file"] = item["source_file"]
        result["raw_event"] = event
        results.append(result)
        print(f"  [{n}/{len(items)}] {alert_id} -> {result.get('verdict')} | "
              f"{result.get('attack_technique')}")
        # Save after each event so progress survives an interruption.
        with open(RESULTS_PATH, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        time.sleep(SLEEP_BETWEEN_CALLS)

    print(f"\nDone. {len(results)} triaged -> {os.path.basename(RESULTS_PATH)}")


if __name__ == "__main__":
    main()
