"""Replay the bounded local experiments. External provenance refreshes have separate commands."""
import argparse
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent


def table(path):
    with path.open(encoding="utf-8-sig",newline="") as stream:
        return list(csv.DictReader(stream))


def audit_ubuntu_archived_inputs():
    catalog=json.loads((HERE/"ubuntu/provenance.json").read_text(encoding="utf-8"))
    packages=catalog["packages"]
    if len(packages)!=4:
        raise ValueError("Incomplete Ubuntu set")
    for pkg in packages:
        pattern=f"libexpat1_{pkg['package']}_{pkg['arch']}.deb"
        found=list((HERE/"ubuntu/archive").rglob(pattern))
        if len(found)!=1 or hashlib.sha256(found[0].read_bytes()).hexdigest()!=pkg["deb_sha256"]:
            raise ValueError(f"Unbound archived package {pattern}")
    raw=table(HERE/"ubuntu/paired_results.csv")
    sha_by_version={p["package"]:p["elf_sha256"] for p in packages}
    if {(r["package"],r["cve"]) for r in raw}!={(v,c) for v in sha_by_version for c in catalog["notices"]}:
        raise ValueError("Incomplete Ubuntu observation keys")
    for r in raw:
        if r["elf_sha256"]!=sha_by_version[r["package"]] or r["version_alert"]!="True":
            raise ValueError("Inconsistent Ubuntu observation")
    if len(raw)!=8 or sum(r["close_with_vendor_evidence"]=="True" for r in raw)!=5:
        raise ValueError("Unexpected Ubuntu evidence summary")


def main():
    options=argparse.ArgumentParser()
    options.add_argument("--time",action="store_true",help="Collect new timing measurements on this machine")
    args=options.parse_args()
    commands=[["run.py"],["experiments/matched_states.py"],["experiments/paired/paired.py"],
              ["experiments/reference_opt/run_comparison.py"],["experiments/zlib/verify_zlib.py","--slide-only"]]
    if args.time:
        commands.append(["experiments/cost/measure.py"])
    for command in commands:
        subprocess.run([sys.executable,*command],cwd=ROOT,check=True)
    audit_ubuntu_archived_inputs()
    a=table(HERE/"reference_opt/comparison.csv")
    observed={r["reference"]:(int(r["decided"]),int(r["false_alerts_closed"]),int(r["wrongly_closed"]))
              for r in a if r["group"]=="all paired"}
    if observed!={"original":(8,4,0),"alternate":(4,2,0)}:
        raise ValueError("Reference contrast diverged from the archived result")
    print("Local replay complete. Ubuntu package digests and archived dispositions agreed. "
          "A fresh signature/index/notice audit is a separate online step.")


if __name__=="__main__":
    main()
