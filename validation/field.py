"""Inspect only the two version alerts for the pinned Android VNDK prebuilt."""
import csv
import json
from time import perf_counter

from verify import HERE, ROOT, checksum, classify, load_rows, prep_reference


def main():
    path = ROOT / "data" / "aaos-vndk33-arm64" / "libexpat.so"
    expected = "758e14742456492af7e9612f15fb6be5c1252931590ca8b0882fdefd5937601f"
    if checksum(path) != expected:
        raise ValueError("public prebuilt differs from pinned field artifact")
    rows = load_rows("references.csv")
    evidence = []
    with (ROOT / "evidence" / "field_targets.csv").open(encoding="utf-8", newline="") as stream:
        tasks = list(csv.DictReader(stream))
    for task in tasks:
        if task["sha256"] != expected or task["sample_id"] != "AAOS-VNDK33":
            raise ValueError("Public candidate does not bind to the pinned field artifact")
        cve = task["cve"]
        digests, references = prep_reference(cve, rows)
        started = perf_counter()
        verdict, records = classify(path, references)
        evidence.append(dict(cve=cve, prediction=verdict, sha256=expected,
                             truth=None, ref_pre_sha256=digests[0], ref_fix_sha256=digests[1],
                             elapsed_s=round(perf_counter() - started, 6), symbols=records))
    (HERE / "field.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    with (HERE / "field.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["sample_id", "cve", "sha256", "prediction", "target_analysis_s"])
        for row in evidence:
            writer.writerow(["AAOS-VNDK33", row["cve"], row["sha256"], row["prediction"], row["elapsed_s"]])


if __name__ == "__main__":
    main()
