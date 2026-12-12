"""Join the sealed predictions with source-provenance labels after inference."""
import csv
import json
import platform
import statistics
from collections import Counter
from importlib.metadata import version

from verify import HERE, SYMBOLS, bound_file, checksum, instructions, load_rows


def function_tokens(row, companion=None):
    name, = SYMBOLS[row["cve"]]
    seq, error = instructions(bound_file(row["path"]), name, companion)
    return () if error else tuple(token for _, token in seq)


def outcome_summary(rows):
    n = len(rows)
    counts = Counter((r["gold"], r["prediction"]) for r in rows)
    correct = sum(r["gold"] == r["prediction"] for r in rows)
    decided = sum(r["prediction"] != "Inconclusive" for r in rows)
    return dict(total=n, decided=decided, inconclusive=n-decided, correct=correct,
                wrong=decided-correct, coverage=decided/n,
                accuracy_on_decided=correct/decided if decided else None,
                correctly_resolved_fraction=correct/n,
                confusion={gold: {p: counts[gold,p] for p in ("Unpatched","Patched","Inconclusive")}
                           for gold in ("Unpatched","Patched")})


def abstention_counts():
    counts = Counter()
    for r in json.loads((HERE / "evidence.json").read_text(encoding="utf-8")):
        if r["prediction"] != "Inconclusive":
            continue
        s, = r["symbols"]
        if "old" not in s:
            reason = s["reason"]
        elif s["old"]["hits"] and s["repair"]["hits"]:
            reason = "both sides have hits"
        elif s["old"]["hits"] or s["repair"]["hits"]:
            reason = "only partial one-sided evidence"
        else:
            reason = "neither side has any hit"
        counts[reason] += 1
    return dict(counts)


def main():
    seal = HERE / "predictions.csv"
    with seal.open(encoding="utf-8", newline="") as stream:
        predictions = list(csv.DictReader(stream))
    manifest = {(r["sample_id"], r["cve"]): r for r in load_rows("manifest.csv")}
    reference_rows = load_rows("references.csv")
    refs = {(r["cve"], r["side"]): function_tokens(r) for r in reference_rows}
    if len(predictions) != len(manifest) or len(manifest) != 30:
        raise ValueError("incomplete factorial matrix")
    rows = []
    keys = set()
    for p in predictions:
        key = p["sample_id"], p["cve"]
        if key in keys:
            raise ValueError("duplicate prediction")
        keys.add(key)
        m = manifest[key]
        if p["sha256"] != m["sha256"]:
            raise ValueError("build/prediction digest mismatch")
        seq = function_tokens(m, bound_file(m["unstripped_path"]))
        equality = [side for side in ("pre","fix") if seq and seq == refs[p["cve"],side]]
        gold = {"A": "Unpatched", "B": "Patched", "C": "Patched"}[m["state"]]
        rows.append(dict(**p, gold=gold, state=m["state"], opt=m["opt"],
                         full_normalized_function_equal_to=",".join(equality) if equality else
                         ("none" if seq else "unavailable")))
    with (HERE / "scored.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    by = lambda name: {k: outcome_summary([r for r in rows if r[name] == k])
                       for k in sorted({r[name] for r in rows})}
    timings = [float(r["target_analysis_s"])*1000 for r in rows]
    overlap = {field: len({r[field] for r in manifest.values()} & {r[field] for r in reference_rows})
               for field in ("sha256", "text_sha256", "library_source_sha256")}
    summary = dict(
        input_predictions_sha256=checksum(seal), all=outcome_summary(rows),
        distinct_target_sha256=len({r["sha256"] for r in rows}),
        by_source_state=by("state"), by_cve=by("cve"), by_optimization=by("opt"),
        abstentions=abstention_counts(), shared_target_reference_digest_values=overlap,
        full_function_equality_audit=dict(Counter(r["full_normalized_function_equal_to"] for r in rows)),
        time_ms=dict(target_single_run_median=statistics.median(timings), target_min=min(timings),
                     target_max=max(timings), reference_preparation_per_cve={
                         r["cve"]: float(r["reference_preparation_s"])*1000 for r in rows}),
        environment=dict(python=platform.python_version(), platform=platform.platform(),
                         capstone=version("capstone"), pyelftools=version("pyelftools")))
    (HERE / "scores.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
