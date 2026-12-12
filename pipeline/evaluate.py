"""Join version, metadata and binary evidence. Build labels enter only in score()."""
import argparse
import csv
import hashlib
import json
import re
import statistics
import time
import uuid
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results"
CPE = "cpe:2.3:a:libexpat_project:libexpat:*:*:*:*:*:*:*:*"
VERSION = re.compile(rb"expat_(\d+\.\d+\.\d+)\x00")


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_rows(path, records):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def resolve(name):
    p = Path(name)
    for base in (ROOT, ROOT / "builds", ROOT / "data"):
        if (base / p).is_file():
            return base / p
    raise FileNotFoundError(name)


def ranges():
    selected = {}
    for path in sorted((ROOT / "evidence").glob("CVE-*.json")):
        cve = json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"][0]["cve"]
        matches = [m for cfg in cve["configurations"] for n in cfg["nodes"]
                   for m in n["cpeMatch"] if m["criteria"] == CPE and m["vulnerable"]]
        if len(matches) != 1 or set(k for k in matches[0] if k.startswith("version")) != {"versionEndExcluding"}:
            raise ValueError(f"Unsupported or ambiguous range: {cve['id']}")
        selected[cve["id"]] = matches[0]["versionEndExcluding"]
    if len(selected) != 5:
        raise ValueError("Missing NVD snapshot")
    return selected


def semver(v):
    return tuple(int(segment) for segment in v.split("."))


def inventory(filename, expected_digest, occurrence):
    blob = resolve(filename).read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    versions = {s.decode("ascii") for s in VERSION.findall(blob)}
    if not blob.startswith(b"\x7fELF") or len(versions) != 1 or digest != expected_digest:
        raise ValueError(f"Unbound artifact or ambiguous ELF version in {filename}")
    version = versions.pop()
    doc = {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
           "serialNumber":"urn:uuid:"+str(uuid.uuid5(uuid.NAMESPACE_URL, "aaos-expat/"+digest+"/"+occurrence)),
           "components":[{"bom-ref":"sha256:"+digest,"type":"library","name":"libexpat","version":version,
                          "hashes":[{"alg":"SHA-256","content":digest}],
                          "evidence":{"occurrences":[{"location":occurrence}]}}]}
    return doc


def classify_metadata(cve, digest, catalog):
    subjects = set(catalog["artifact_subjects"].get(digest, []))
    matches = [r for r in catalog["assertions"] if r["cve"] == cve and r["subject_id"] in subjects]
    states = {r["patch_state"] for r in matches}
    decision = next(iter(states)) if len(states) == 1 else "Inconclusive"
    return decision, bool(len(states) > 1), "|".join(sorted(subjects)), "|".join(r["source"] for r in matches)


def bind_sbom(document, artifact, occurrence):
    """Read the component declaration and bind it to the supplied bytes at its recorded path."""
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    candidates = [c for c in document["components"]
                  if c.get("name") == "libexpat" and
                  any(o["location"] == occurrence for o in c.get("evidence",{}).get("occurrences",[])) and
                  any(h["alg"] == "SHA-256" and h["content"].lower() == digest for h in c.get("hashes",[]))]
    if len(candidates) != 1:
        raise ValueError("Missing or ambiguous SBOM-to-ELF binding")
    return candidates[0]["version"],digest


def evidence_rows(targets, guesses, scope, metadata, field):
    by_case = {(r["sample_id"], r["cve"]): r for r in guesses}
    target_keys = {(r["sample_id"],r["cve"]) for r in targets}
    if len(by_case) != len(guesses) or len(target_keys) != len(targets) or target_keys != set(by_case):
        raise ValueError("Prediction and input keys must match one to one")
    assessments = []
    for t in targets:
        label, cve = t["sample_id"], t["cve"]
        start = time.perf_counter_ns()
        path = resolve(t["path"])
        occurrence = path.relative_to(ROOT).as_posix()
        bom_path = OUT / "sboms" / (label+".cdx.json")
        version, digest = bind_sbom(json.loads(bom_path.read_text(encoding="utf-8")),path,occurrence)
        if t["sha256"].lower() != digest:
            raise ValueError("Pre-scored input no longer matches SBOM")
        candidate = semver(version) < semver(scope[cve])
        lookup_end = time.perf_counter_ns()
        mstate, conflict, scoped_to, used_meta = classify_metadata(cve, digest, metadata) if candidate else ("NoAlert",False,"","")
        meta_end = time.perf_counter_ns()
        pred = by_case[(label,cve)]
        if pred["sha256"].lower() != digest or pred["prediction"] not in ("Patched","Unpatched","Inconclusive"):
            raise ValueError("Mismatched binary verification record")
        bstate = pred["prediction"]
        final = "NoAlert" if not candidate else bstate
        if candidate and mstate != "Inconclusive":
            final = mstate if bstate in ("Inconclusive",mstate) else "Inconclusive"
        if conflict:
            final = "Inconclusive"
        assessments.append(dict(sample_id=label,cve=cve,sha256=digest,scope=field,
            sbom=f"results/sboms/{bom_path.name}",observed_version=version,end_exclusive=scope[cve],
            candidate=int(candidate),version_action="Retain" if candidate else "NoAlert",
            metadata_subjects=scoped_to,applicable_metadata=used_meta,metadata_state=mstate,binary_evidence=bstate,combined_state=final,
            binary_action=("NoAlert" if not candidate else "Close" if final=="Patched" else "Retain" if final=="Unpatched" else "Review"),
            sbom_bind_range_ms=round((lookup_end-start)/1e6,4),metadata_lookup_ms=round((meta_end-lookup_end)/1e6,4)))
    if len(by_case) != len(assessments):
        raise ValueError("Extra or duplicate predictions")
    return assessments


def score(assessments, gold):
    labels = {(r["sample_id"],r["cve"]):r for r in gold}
    joined = []
    for a in assessments:
        g = labels[(a["sample_id"],a["cve"])]
        if a["sha256"] != g["sha256"] or a["observed_version"] != g["version"]:
            raise ValueError("Build/observed identity mismatch")
        joined.append(dict(a, state=g["state"], opt=g["opt"]))
    if len(joined) != 30 or len(labels) != 30 or len({(j["cve"],j["state"],j["opt"]) for j in joined}) != 30:
        raise ValueError("Incomplete controlled factorial design")
    write_rows(OUT / "assessments.csv",joined)
    counts = []
    for key, subset in [("all",joined)]+[(k,[j for j in joined if j["cve"]==k]) for k in sorted({j["cve"] for j in joined})]:
        for state in sorted({j["state"] for j in subset}):
            group=[j for j in subset if j["state"]==state]
            outcomes=Counter(j["binary_evidence"] for j in group)
            counts.append(dict(cve=key,state=state,n=len(group),alerts=sum(j["candidate"] for j in group),
                               patched=outcomes["Patched"],unpatched=outcomes["Unpatched"],inconclusive=outcomes["Inconclusive"]))
    write_rows(OUT / "state_counts.csv",counts)
    summary = dict(pairs=len(joined),distinct_target_files=len({j["sha256"] for j in joined}),
                   eligible=sum(j["candidate"] for j in joined),
                   metadata_bound=sum(j["metadata_state"] in ("Patched","Unpatched") for j in joined),
                   median_sbom_bind_range_ms=statistics.median(j["sbom_bind_range_ms"] for j in joined),
                   median_metadata_lookup_ms=statistics.median(j["metadata_lookup_ms"] for j in joined))
    save(OUT / "pipeline_summary.json",summary)
    eligible = [j for j in joined if j["candidate"]]
    assert Counter(j["state"] for j in eligible) == {"A":10,"B":10}
    policies=[("version",["Inconclusive"]*len(eligible)),("version_metadata",[j["metadata_state"] for j in eligible]),
              ("version_metadata_binary",[j["combined_state"] for j in eligible])]
    ledgers=[]
    for method, decisions in policies:
        ledger=Counter((j["state"],d) for j,d in zip(eligible,decisions))
        ledgers.append(dict(policy=method,eligible=len(eligible),false_alerts=10,false_alerts_closed=ledger["B","Patched"],
                            truly_unpatched=10,unpatched_incorrectly_closed=ledger["A","Patched"],
                            unpatched_confirmed=ledger["A","Unpatched"],unresolved_open=decisions.count("Inconclusive"),
                            total_open=len(eligible)-decisions.count("Patched")))
    write_rows(OUT/"policy_comparison.csv",ledgers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--field-targets",type=Path)
    parser.add_argument("--field-predictions",type=Path)
    args=parser.parse_args()
    (OUT/"sboms").mkdir(parents=True,exist_ok=True)
    scope = ranges()
    metadata = json.loads((ROOT/"evidence"/"metadata_catalog.json").read_text(encoding="utf-8"))
    records = evidence_rows(rows(ROOT/"builds"/"targets.csv"),rows(ROOT/"validation"/"predictions.csv"),scope,metadata,"controlled")
    score(records,rows(ROOT/"builds"/"manifest.csv"))
    if args.field_targets and args.field_predictions:
        field=evidence_rows(rows(args.field_targets),rows(args.field_predictions),scope,metadata,"AOSP prebuilt")
        write_rows(OUT/"field_assessments.csv",field)
        version=field[0]["observed_version"]
        all_ranges=[dict(cve=cve,observed_version=version,end_exclusive=end,candidate=int(semver(version)<semver(end))) for cve,end in sorted(scope.items())]
        if {f["cve"] for f in all_ranges if f["candidate"]} != {f["cve"] for f in field}:
            raise ValueError("Public snapshot candidate set differs from the assessed set")
        write_rows(OUT/"field_version_gate.csv",all_ranges)


if __name__=="__main__":
    main()
