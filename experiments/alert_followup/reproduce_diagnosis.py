"""Reconstruct the fourteen original, eligible abstentions from archived evidence."""
import csv
import json
from collections import Counter
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def keyed(records):
    result = {}
    for row in records:
        key = (row["sample_id"], row["cve"])
        if key in result:
            raise ValueError(f"Repeated observation {key}")
        result[key] = row
    return result


def read_csv(name):
    with (ROOT / name).open(encoding="utf-8-sig", newline="") as stream:
        return keyed(csv.DictReader(stream))


def cause(symbol):
    if "old" not in symbol:
        if symbol["reason"] != "target: expected one defined symbol, found 0":
            raise ValueError(f"Unexpected localization evidence: {symbol['reason']}")
        return "target_symbol_absent"
    old_hits = symbol["old"]["hits"]
    fixed_hits = symbol["repair"]["hits"]
    if old_hits and fixed_hits:
        return "conflicting_windows"
    if not old_hits and not fixed_hits:
        return "no_windows"
    side = "old" if old_hits else "repair"
    if symbol[side]["full"]:
        raise ValueError("Full one-sided evidence contradicts the archived abstention")
    return f"partial_{side}_only"


def main():
    observations = read_csv("results/assessments.csv")
    frozen_predictions = read_csv("validation/predictions.csv")
    traces = keyed(json.loads((ROOT / "validation/evidence.json").read_text(encoding="utf-8")))
    if not (set(observations) == set(frozen_predictions) == set(traces)) or len(observations) != 30:
        raise ValueError("The original controlled observation keys do not match")

    rows = []
    for key, row in observations.items():
        prediction, trace = frozen_predictions[key], traces[key]
        if not (prediction["sha256"] == row["sha256"]
                and prediction["prediction"] == trace["prediction"] == row["binary_evidence"]):
            raise ValueError(f"Archived records disagree for {key}")
        if row["candidate"] != "1" or row["binary_action"] != "Review":
            continue
        if row["state"] not in ("A", "B") or trace["prediction"] != "Inconclusive":
            raise ValueError(f"Unexpected reviewed state for {key}")
        symbol, = trace["symbols"]
        rows.append(dict(sample_id=key[0], cve=key[1], target_sha256=row["sha256"],
                         state=row["state"], gold={"A":"Unpatched", "B":"Patched"}[row["state"]],
                         target_opt=row["opt"], old_verdict=trace["prediction"], function=symbol["symbol"],
                         failure=cause(symbol), frozen_reason=symbol["reason"],
                         reference_regions=symbol.get("regions", ""),
                         old_regions_with_hits=symbol.get("old", {}).get("hits", ""),
                         repaired_regions_with_hits=symbol.get("repair", {}).get("hits", "")))
    if Counter(r["state"] for r in rows) != {"A":8, "B":6}:
        raise ValueError("The archived abstention population changed")
    rows.sort(key=lambda r: (r["cve"], r["state"], r["target_opt"]))
    with (HERE / "diagnosis.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(dict(sorted(Counter(r["failure"] for r in rows).items())))


if __name__ == "__main__":
    main()
