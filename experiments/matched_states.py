"""Score version-identical old/backport pairs without counting the upgrades as alerts."""
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent


def read_csv(path):
    with path.open(encoding="utf-8-sig",newline="") as stream:
        return list(csv.DictReader(stream))


def write_csv(path,rows):
    with path.open("w",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    assessments=read_csv(ROOT/"results/assessments.csv")
    manifests={r["sample_id"]:r for r in read_csv(ROOT/"builds/manifest.csv")}
    cases={r["cve"]:r for r in json.loads((ROOT/"data/cases.json").read_text())}
    groups=defaultdict(dict)
    for r in assessments:
        g=manifests[r["sample_id"]]
        if g["sha256"]!=r["sha256"] or g["state"]!=r["state"] or g["cve"]!=r["cve"]:
            raise ValueError("Artifact identity or state mismatch")
        group=groups[r["cve"],r["opt"]]
        if r["state"] in group:
            raise ValueError("Duplicate state in triplet")
        group[r["state"]]=r
    if len(groups)!=10:
        raise ValueError("Incomplete matched design")
    triplets=[]
    for (cve,opt),members in sorted(groups.items()):
        a,b,c=[members[s] for s in ("A","B","C")]
        ga,gb,gc=[manifests[r["sample_id"]] for r in (a,b,c)]
        valid=(ga["source_commit"]==gb["source_commit"]==cases[cve]["old_release_commit"]
               and not ga["patch_commit"] and gb["patch_commit"]==cases[cve]["fix_commit"]
               and gc["source_commit"]==cases[cve]["fixed_release_commit"] and not gc["patch_commit"]
               and a["observed_version"]==b["observed_version"] and a["sha256"]!=b["sha256"]
               and [a["candidate"],b["candidate"],c["candidate"]]==["1","1","0"])
        if not valid:
            raise ValueError(f"Unmatched source or invalid comparator {cve} {opt}")
        old=a["binary_evidence"]
        backport=b["binary_evidence"]
        if old=="Patched" or backport=="Unpatched":
            status="one_or_more_wrong"
        elif old=="Unpatched" and backport=="Patched":
            status="both_correct"
        elif backport=="Patched":
            status="backport_only"
        elif old=="Unpatched":
            status="old_only"
        else:
            status="both_inconclusive"
        triplets.append(dict(cve=cve,target_opt=opt,shared_old_version=a["observed_version"],
            old_id=a["sample_id"],backport_id=b["sample_id"],upgrade_id=c["sample_id"],
            old_verdict=old,backport_verdict=backport,upgrade_verdict=c["binary_evidence"],
            same_version_pair=status,upgrade_alert=int(c["candidate"]),fix_commit=gb["patch_commit"]))
    write_csv(HERE/"same_version_pairs.csv",triplets)
    counts=Counter(r["same_version_pair"] for r in triplets)
    by_fix=[]
    for cve in sorted(cases):
        levels=[r for r in triplets if r["cve"]==cve]
        if {r["target_opt"] for r in levels}!={"O1","O2"}:
            raise ValueError("Missing optimization level")
        by_fix.append(dict(cve=cve,old_version=cases[cve]["old_version"],
            first_fixed_version=cases[cve]["first_fixed_version"],
            backport_confirmed_settings=sum(r["backport_verdict"]=="Patched" for r in levels),
            both_sides_correct_settings=sum(r["same_version_pair"]=="both_correct" for r in levels),
            wrong_pair_settings=sum(r["same_version_pair"]=="one_or_more_wrong" for r in levels)))
    write_csv(HERE/"same_version_by_fix.csv",by_fix)
    print(f"{len(triplets)} matched triplets, {len(by_fix)} distinct fixes; {dict(counts)}")


if __name__=="__main__":
    main()
