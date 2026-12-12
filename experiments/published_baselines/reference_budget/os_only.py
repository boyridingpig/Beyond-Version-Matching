"""Reapply frozen evidence to one -Os pair per CVE. No alternate reference manifest is loaded."""
import argparse
import csv
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FOLLOWUP = ROOT / "experiments" / "alert_followup"
sys.path[:0] = [str(FOLLOWUP), str(FOLLOWUP / "semantic")]
from compare import combine
import replay_semantic as sem

verify = sem.verify
UNKNOWN = "Inconclusive"


def write(name, records):
    with (HERE / name).open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def predict(strip):
    refs = verify.load_rows("references.csv")
    expected = {(cve, side, "Os") for cve in verify.SYMBOLS for side in ("pre", "fix")}
    if len(refs) != len(expected) or {(r["cve"], r["side"], r["opt"]) for r in refs} != expected:
        raise ValueError("Expected exactly one -Os pair per CVE")
    catalog = []
    controls = []
    with tempfile.TemporaryDirectory() as temp:
        stripped = Path(temp) / "reference.so"
        for r in refs:
            path = verify.bound_file(r["path"])
            if verify.checksum(path) != r["sha256"] or sem.build.sha(sem.build.elf_text(path.read_bytes())) != r["text_sha256"]:
                raise ValueError("Bad reference binding")
            subprocess.run([strip, "--strip-all", "-o", str(stripped), str(path)], check=True)
            catalog.append(dict(cve=r["cve"], side=r["side"], opt="Os", sha256=r["sha256"],
                                stripped_sha256=verify.checksum(stripped), text_sha256=r["text_sha256"]))
            if r["cve"] == sem.CVE:
                funcs = sem.exported(path)
                ok, _, events = sem.check(funcs)
                expected_repair = r["side"] == "fix"
                controls.append(dict(side=r["side"], control="unmodified", observed=ok, expected=expected_repair))
                if expected_repair and ok:
                    controls.extend(dict(side="fix", control=name, observed=result, expected=False)
                                    for name, result in sem.masked_checks(funcs, events))
    write("os_references.csv", catalog)
    write("os_semantic_controls.csv", controls)
    validated = len(controls) == 13 and all(c["observed"] == c["expected"] for c in controls)
    targets = verify.load_rows("targets.csv")
    local = {cve: verify.prep_reference(cve, refs)[1] for cve in verify.SYMBOLS}
    blind = []
    for t in targets:
        cve = t["cve"]
        if t["opt"] not in {"O1", "O2"}:
            raise ValueError("Target does not match the held-out target profile")
        path, companion = verify.bound_file(t["path"]), verify.bound_file(t["unstripped_path"])
        digest = verify.checksum(path)
        if digest != t["sha256"]:
            raise ValueError("Bad target binding")
        bank = [r for r in catalog if r["cve"] == cve]
        if len({r["stripped_sha256"] for r in bank}) != 2:
            raise ValueError("Ambiguous single-pair full-file reference")
        same = [r["side"] for r in bank if r["stripped_sha256"] == digest]
        identity = {"pre": "Unpatched", "fix": "Patched"}[same[0]] if same else UNKNOWN
        baseline, _ = verify.classify(path, local[cve], companion)
        overlap = any(r["sha256"] in {digest, verify.checksum(companion)} or
                      r["text_sha256"] == sem.build.sha(sem.build.elf_text(path.read_bytes())) for r in bank)
        positive = False
        if cve == sem.CVE and validated and not overlap:
            try:
                positive = sem.check(sem.exported(path))[0]
            except sem.Abstain:
                pass
        blind.append(dict(sample_id=t["sample_id"], cve=cve, sha256=digest, opt=t["opt"],
                          original_os_only=baseline, os_identity=identity, local_overlap=overlap,
                          os_semantic=positive, os_singlepair_adapted=combine(baseline, positive, identity)))
    write("blind_predictions.csv", blind)


def score():
    predictions = sem.rows(HERE / "blind_predictions.csv")
    gold = {(r["sample_id"], r["cve"]): r for r in sem.rows(ROOT / "results" / "assessments.csv")}
    if len(predictions) != 30 or len(gold) != 30:
        raise ValueError("Wrong population")
    scored = []
    for p in predictions:
        g = gold[p["sample_id"], p["cve"]]
        if p["sha256"] != g["sha256"] or p["original_os_only"] != g["binary_evidence"]:
            raise ValueError("Binding or original local verifier differs")
        if g["candidate"] == "1":
            scored.append(dict(p, state=g["state"]))
    if Counter(r["state"] for r in scored) != {"A": 10, "B": 10}:
        raise ValueError("Wrong alert population")
    summary = []
    for arm in ("original_os_only", "os_identity", "os_singlepair_adapted"):
        counts = Counter((r["state"], r[arm]) for r in scored)
        summary.append(dict(arm=arm, fixed_closed=counts["B", "Patched"], unpatched_closed=counts["A", "Patched"],
                            unpatched_confirmed=counts["A", "Unpatched"], patched_marked_old=counts["B", "Unpatched"],
                            review=counts["A", UNKNOWN]+counts["B", UNKNOWN]))
    write("summary.csv", summary)
    print(summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["predict", "score"])
    parser.add_argument("--strip", type=Path, default=Path(os.environ.get("LOCALAPPDATA", ".")) /
                        "AAOSResearchTools/android-ndk-r27d/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-strip.exe")
    args = parser.parse_args()
    if args.step == "predict":
        predict(args.strip)
    else:
        score()
