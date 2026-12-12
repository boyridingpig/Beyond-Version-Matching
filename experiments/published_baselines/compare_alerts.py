"""Recompute the comparison from predictions, using identical alert IDs for every row."""
import csv
from collections import Counter, defaultdict
from pathlib import Path


HERE = Path(__file__).resolve().parent


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def main():
    assessed = read(HERE.parent / "alert_followup" / "all30.csv")
    alerts = {r["sample_id"]: r for r in assessed if r["candidate"] == "1"}
    if Counter(r["gold"] for r in alerts.values()) != {"Patched": 10, "Unpatched": 10}:
        raise ValueError("Unexpected cohort")
    predictions = defaultdict(dict)

    def add(method, references, row, label):
        sample = row["sample_id"]
        if sample not in alerts:
            return
        target = alerts[sample]
        if (row["cve"], row["sha256"]) != (target["cve"], target["sha256"]):
            raise ValueError(f"Target mismatch for {sample}")
        group = predictions[references, method]
        if label not in {"Patched", "Unpatched", "Inconclusive"} or sample in group:
            raise ValueError(f"Invalid or duplicate prediction for {method}, {sample}")
        group[sample] = label

    for row in assessed:
        add("Our combined method", "Os/O1/O2", row, row["combined"])
    for row in read(HERE / "reference_budget" / "blind_predictions.csv"):
        add("Our method (single-profile adaptation)", "Os", row, row["os_singlepair_adapted"])
    for row in read(HERE / "similarity" / "blind_predictions.csv"):
        budget = {"all_profiles": "Os/O1/O2", "cross_opt_Os": "Os"}[row["setting"]]
        add(row["method"] + " (nearest reference)", budget, row, row["prediction"])
    label_map = {"fixed": "Patched", "unpatched": "Unpatched", "indeterminate": "Inconclusive"}
    for filename, budget in [("predictions-os.csv", "Os"),
                             ("predictions-matched.csv", "single target-matched O1 or O2"),
                             ("predictions-fullbank.csv", "Os/O1/O2")]:
        for row in read(HERE / "patchtest" / filename):
            add(f"BinXray (Capstone, {row['locator']})", budget, row, label_map[row["prediction"]])

    summaries = []
    details = []
    for (budget, method), group in predictions.items():
        if group.keys() != alerts.keys():
            raise ValueError(f"Missing alerts for {method} under {budget}")
        counts = Counter((alerts[s]["gold"], label) for s, label in group.items())
        for sample in sorted(group):
            target = alerts[sample]
            details.append(dict(reference_profiles=budget, method=method, sample_id=sample,
                                cve=target["cve"], gold=target["gold"], prediction=group[sample]))
        summaries.append(dict(reference_profiles=budget, method=method, alerts=len(alerts),
                              correct_closures=counts["Patched", "Patched"],
                              unsafe_closures=counts["Unpatched", "Patched"],
                              confirmed_unpatched=counts["Unpatched", "Unpatched"],
                              fixed_marked_unpatched=counts["Patched", "Unpatched"],
                              review=sum(n for (_, label), n in counts.items() if label == "Inconclusive")))
    for name, rows in [("local_comparison.csv", summaries), ("local_alert_decisions.csv", details)]:
        with (HERE / name).open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


if __name__ == "__main__":
    main()
