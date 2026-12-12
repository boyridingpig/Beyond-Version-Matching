"""Replay the study on bundled ELF files. Run from any working directory."""
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def read_csv(path):
    with (ROOT/path).open(encoding="utf-8-sig",newline="") as stream:
        return list(csv.DictReader(stream))


def main():
    for script in ("pipeline/prepare_metadata.py","pipeline/inventory.py","validation/verify.py","validation/field.py","validation/score.py"):
        subprocess.run([sys.executable,ROOT/script],cwd=ROOT,check=True)
    subprocess.run([sys.executable,ROOT/"pipeline/evaluate.py","--field-targets","evidence/field_targets.csv",
                    "--field-predictions","validation/field.csv"],cwd=ROOT,check=True)
    policies=read_csv("results/policy_comparison.csv")
    controlled=read_csv("results/assessments.csv")
    selected=read_csv("results/field_assessments.csv")
    signatures=[(r["sample_id"],r["cve"],r["sha256"],r["observed_version"],r["candidate"],
                 r["metadata_state"],r["binary_evidence"],r["binary_action"]) for r in controlled+selected]
    digest=hashlib.sha256(json.dumps(sorted(signatures),separators=(",",":")).encode()).hexdigest()
    benchmark=json.loads((ROOT/"evidence/frozen_decisions.json").read_text())
    if digest != benchmark["sha256"] or policies != benchmark["policy_comparison"]:
        raise ValueError("Replayed identities or decisions differ from the archived observations")
    print(f"{len(controlled)} controlled cases and {len(selected)} public alerts reproduced.")
    print("Decision checksum:",digest)
    print(json.dumps(policies[-1]))


if __name__=="__main__":
    main()
