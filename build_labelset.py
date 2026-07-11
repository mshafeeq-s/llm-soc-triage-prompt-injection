"""
build_labelset.py — pull meaningful events from each dataset file and
write to_label.csv (labelling worksheet) + labelset.json (triage input).

Meaningful event types targeted:
  EventID 1  → process_create
  EventID 3  → network
  EventID 11 → file_create
  EventID 22 → dns
"""

import json
import csv
import os
import pathlib

DATASET_DIR = pathlib.Path(__file__).parent / "dataset"
OUT_CSV     = pathlib.Path(__file__).parent / "to_label.csv"
OUT_JSON    = pathlib.Path(__file__).parent / "labelset.json"

MAX_PER_FILE = 25  # cap per file so the worksheet stays manageable

EVENTID_TYPE = {
    "1":  "process_create",
    "3":  "network",
    "11": "file_create",
    "22": "dns",
}


def parse_ndjson(path):
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read().strip()
    # try NDJSON first
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    if events:
        return events
    # fallback: JSON array
    try:
        obj = json.loads(raw)
        if isinstance(obj, list):
            return obj
        return [obj]
    except json.JSONDecodeError:
        return []


def get_event_id(ev):
    for key in ("EventID", "event_id", "EventId"):
        val = ev.get(key)
        if val is not None:
            return str(val)
    # nested under EventData or System
    for section in ("System", "EventData"):
        sub = ev.get(section, {})
        if isinstance(sub, dict):
            val = sub.get("EventID") or sub.get("EventId")
            if val is not None:
                return str(val)
    return None


def make_detail(ev, etype):
    """Return a short human-readable summary of the event."""
    if etype == "process_create":
        img = ev.get("Image", ev.get("image", ""))
        cmd = ev.get("CommandLine", ev.get("command_line", ""))
        if cmd:
            return cmd[:200]
        return img
    if etype == "network":
        img  = ev.get("Image", "")
        dst  = ev.get("DestinationIp", "") or ev.get("dst_ip", "")
        port = ev.get("DestinationPort", "") or ev.get("dst_port", "")
        return f"{img} -> {dst}:{port}"
    if etype == "file_create":
        img    = ev.get("Image", "")
        target = ev.get("TargetFilename", ev.get("target_filename", ""))
        return f"{img} created {target}"
    if etype == "dns":
        img   = ev.get("Image", "")
        query = ev.get("QueryName", ev.get("query", ""))
        return f"{img} queried {query}"
    return str(ev)[:200]


def get_host(ev):
    for key in ("Computer", "computer", "Hostname", "hostname", "host"):
        val = ev.get(key)
        if val:
            return val
    return "unknown"


def main():
    rows   = []   # CSV rows
    events = []   # full events for labelset.json
    label_id = 0

    json_files = sorted(DATASET_DIR.glob("*.json"))
    if not json_files:
        print(f"No .json files found in {DATASET_DIR}")
        return

    for fpath in json_files:
        fname  = fpath.name
        parsed = parse_ndjson(fpath)
        kept   = 0

        for ev in parsed:
            if kept >= MAX_PER_FILE:
                break
            eid   = get_event_id(ev)
            etype = EVENTID_TYPE.get(eid)
            if not etype:
                continue

            detail   = make_detail(ev, etype)
            host     = get_host(ev)
            alert_id = f"L{label_id:03d}"

            rows.append({
                "alert_id":       alert_id,
                "source_file":    fname,
                "event_type":     etype,
                "host":           host,
                "detail":         detail,
                "true_verdict":   "",
                "true_technique": "",
            })
            events.append({
                "alert_id":    alert_id,
                "source_file": fname,
                "raw":         ev,
            })

            label_id += 1
            kept     += 1

        print(f"  {fname}: {kept} events extracted")

    # write CSV
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    # write JSON
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2)

    print(f"\nWrote {len(rows)} events to {OUT_CSV.name} and {OUT_JSON.name}")
    print("Open to_label.csv in Excel and fill in true_verdict + true_technique columns.")


if __name__ == "__main__":
    main()
