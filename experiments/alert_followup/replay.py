"""Offline replay using the frozen samples, archived references and bound source maps."""
import csv
import itertools
import subprocess
import sys
from pathlib import Path

from compare import combine

HERE=Path(__file__).resolve().parent


def main():
    for baseline,local,identity in itertools.product(
            ("Patched","Unpatched","Inconclusive"),(False,True),("Patched","Unpatched","Inconclusive")):
        if "Unpatched" in (baseline,identity) and combine(baseline,local,identity)=="Patched":
            raise ValueError("Conflicting old-side evidence must never close an alert")
    steps=["reproduce_diagnosis.py","audit_reference_identity.py","reference_identity.py",
           "stable/replay_stable.py","source/replay_source.py","source_profile/check_profile.py",
           "semantic/replay_semantic.py","counter_semantic/probe_reference.py","compare.py"]
    for step in steps:
        subprocess.run([sys.executable,HERE/step],cwd=HERE,check=True)
    with (HERE/"methods.csv").open(encoding="utf-8",newline="") as f:
        final=next(r for r in csv.DictReader(f) if r["scope"]=="all20" and r["method"]=="combined")
    print("Full candidate results:",final)


if __name__=="__main__":
    main()
