"""Paired, offline ablations on the original fixed Android Expat benchmark."""
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[1]
sys.path.insert(0, str(ROOT / "validation"))
import verify

VERIFIER_HASH = "98d316d92b01a3dee4a52cd5ba7d96b4ae8f94322dab092cad2785ca80750c50"
MODES = ("with_map", "elf_only")


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save(name, rows):
    with (OUT / name).open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def key(record):
    return record["sample_id"], record["cve"]


def reason(record):
    if "address" not in record:
        return record["reason"]
    if record["state"] != "Inconclusive":
        return record["reason"]
    old = record["old"]["hits"]
    fix = record["repair"]["hits"]
    if old and fix:
        return "both sides match"
    if old or fix:
        return "one side partially matches"
    return "neither side matches"


def run_blind():
    # This stage uses only identifiers, hashes, approved inputs and the original verifier.
    tasks = verify.load_rows("targets.csv")
    refs = verify.load_rows("references.csv")
    if len(tasks) != 30 or len({key(t) for t in tasks}) != 30 or len(refs) != 10:
        raise ValueError("unexpected benchmark dimensions")
    reference_digests = {r["sha256"] for r in refs}
    results = []
    for cve in sorted(verify.SYMBOLS):
        digests, template = verify.prep_reference(cve, refs)
        for target in (t for t in tasks if t["cve"] == cve):
            path = verify.bound_file(target["path"])
            companion = verify.bound_file(target["unstripped_path"])
            sha = verify.checksum(path)
            symbol_sha = verify.checksum(companion)
            if sha != target["sha256"] or {sha, symbol_sha} & reference_digests:
                raise ValueError("unbound target or reference overlap")
            row = dict(sample_id=target["sample_id"], cve=cve, opt=target["opt"],
                       sha256=sha, companion_sha256=symbol_sha,
                       ref_pre_sha256=digests[0], ref_fix_sha256=digests[1])
            for mode, mapping in zip(MODES, (companion, None)):
                decision, (record,) = verify.classify(path, template, mapping)
                row["function"] = record["symbol"]
                row[mode+"_decision"] = decision
                row[mode+"_localized"] = int("address" in record)
                row[mode+"_reason"] = reason(record)
                row[mode+"_regions"] = record.get("regions", "")
                row[mode+"_old_hits"] = record.get("old", {}).get("hits", "")
                row[mode+"_repair_hits"] = record.get("repair", {}).get("hits", "")
            results.append(row)
    return results


def attach_labels(results):
    manifest = {key(r): r for r in verify.load_rows("manifest.csv")}
    original = {key(r): r for r in read(ROOT / "results/assessments.csv")}
    for r in results:
        source, archived = manifest[key(r)], original[key(r)]
        if not (r["sha256"] == source["sha256"] == archived["sha256"]
                and r["companion_sha256"] == source["unstripped_sha256"]
                and r["with_map_decision"] == archived["binary_evidence"]):
            raise ValueError("baseline replay, source binding, or comparison failed")
        r.update(state=source["state"], gold="Unpatched" if source["state"] == "A" else "Patched",
                 library_source_sha256=source["library_source_sha256"], candidate=int(archived["candidate"]))
        for mode in MODES:
            r[mode+"_incorrect_close"] = int(bool(r["candidate"]) and r["gold"] == "Unpatched"
                                              and r[mode+"_decision"] == "Patched")
    return sorted(results, key=lambda r: (r["cve"], r["state"], r["opt"]))


def optimization_pairs(labeled):
    pairs = []
    groups = sorted({(r["cve"], r["state"]) for r in labeled})
    for cve, state in groups:
        a, b = (r for r in labeled if (r["cve"], r["state"]) == (cve, state))
        if not (a["opt"] == "O1" and b["opt"] == "O2" and a["sha256"] != b["sha256"]
                and a["library_source_sha256"] == b["library_source_sha256"]
                and a["ref_pre_sha256"] == b["ref_pre_sha256"] and a["ref_fix_sha256"] == b["ref_fix_sha256"]):
            raise ValueError("unmatched optimization pair")
        row = dict(cve=cve, state=state, gold=a["gold"], candidate=a["candidate"], function=a["function"],
                   library_source_sha256=a["library_source_sha256"], O1_id=a["sample_id"], O2_id=b["sample_id"],
                   O1_sha256=a["sha256"], O2_sha256=b["sha256"])
        for mode in MODES:
            fields = ["decision", "localized", "reason", "old_hits", "repair_hits", "incorrect_close"]
            for opt, item in (("O1", a), ("O2", b)):
                for field in fields:
                    row[f"{mode}_{opt}_{field}"] = item[f"{mode}_{field}"]
            row[f"{mode}_decision_changed"] = int(a[mode+"_decision"] != b[mode+"_decision"])
            row[f"{mode}_region_hit_counts_changed"] = int(
                (a[mode+"_old_hits"], a[mode+"_repair_hits"]) != (b[mode+"_old_hits"], b[mode+"_repair_hits"]))
        pairs.append(row)
    return pairs


def metrics(rows, mode):
    decisions = Counter(r[mode+"_decision"] for r in rows)
    return dict(localized=sum(r[mode+"_localized"] for r in rows), decisions=dict(decisions),
                decided=sum(v for k, v in decisions.items() if k != "Inconclusive"),
                correct=sum(r[mode+"_decision"] == r["gold"] for r in rows),
                incorrect_close=sum(r[mode+"_incorrect_close"] for r in rows),
                correctly_closed_backport_alerts=sum(r["state"] == "B" and r["candidate"]
                                                      and r[mode+"_decision"] == "Patched" for r in rows),
                abstention_reasons=dict(Counter(r[mode+"_reason"] for r in rows
                                               if r[mode+"_decision"] == "Inconclusive")))


def main():
    verifier_file = ROOT / "validation/verify.py"
    # Hash normalized newlines so both CRLF and LF checkouts reproduce the published protocol.
    normalized_hash = hashlib.sha256(verifier_file.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    if normalized_hash != VERIFIER_HASH:
        raise ValueError("original verifier has changed")
    results = attach_labels(run_blind())
    pairs = optimization_pairs(results)
    summary = {
        "verifier_sha256_normalized_lf": normalized_hash,
        "input_pairs": len(results),
        "unique_target_elfs": len({r["sha256"] for r in results}),
        "eligible_version_alerts": sum(r["candidate"] for r in results),
        "eligible_backports": sum(r["candidate"] for r in results if r["state"] == "B"),
        "unchanged_source_optimization_pairs": len(pairs),
        "unchanged_decisions_with_map_removed": sum(r["with_map_decision"] == r["elf_only_decision"] for r in results),
        "decided_to_inconclusive": sum(r["with_map_decision"] != "Inconclusive" and
                                         r["elf_only_decision"] == "Inconclusive" for r in results),
        "lost_localizations_with_map_removed": sum(r["with_map_localized"] > r["elf_only_localized"] for r in results),
        "by_condition": {m: metrics(results, m) for m in MODES},
        "optimization": {m: {"verdict_changes": sum(p[m+"_decision_changed"] for p in pairs),
                             "region_hit_count_changes": sum(p[m+"_region_hit_counts_changed"] for p in pairs)}
                         for m in MODES},
    }
    save("symbol_pairs.csv", results)
    save("optimization_pairs.csv", pairs)
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
