"""Independent whole-file audit. Re-strip every known reference and prepare all predictions before scoring."""
import argparse
import csv
import hashlib
import json
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def read(p):
    with p.open(encoding="utf-8-sig",newline="") as f:
        return list(csv.DictReader(f))


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def write(p, rows):
    with p.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def verify_blind(strip):
    index=defaultdict(list)
    pairs=defaultdict(set)
    with tempfile.TemporaryDirectory(prefix="ndk-strip-audit-") as temp:
        for folder in (ROOT/"builds", ROOT/"experiments/reference_opt"):
            for ref in read(folder/"references.csv"):
                src=folder/ref["path"]
                if sha(src)!=ref["sha256"]:
                    raise ValueError("Reference SHA mismatch")
                path=Path(temp)/f"{ref['cve']}-{ref['opt']}-{ref['side']}.so"
                subprocess.run([strip,"--strip-all",src,"-o",path],check=True)
                stripped=sha(path)
                pairs[ref["cve"],ref["opt"]].add(ref["side"])
                index[ref["cve"],stripped].append((ref["side"],ref["opt"],ref["source_commit"],path.read_bytes()))
        if len(pairs)!=15 or any(x!={"fix","pre"} for x in pairs.values()):
            raise ValueError("Incomplete reference pairs")
        if any(len({a[0] for a in refs})!=1 for refs in index.values()):
            raise ValueError("Reference certificate conflict")
        parent={r["sample_id"]:r for r in read(HERE/"identity_blind.csv")}
        stable={r["sample_id"]:r for r in read(HERE/"stable/blind_predictions.csv")}
        source={r["sample_id"]:r for r in read(HERE/"source/blind_source.csv")}
        old={r["sample_id"]:r for r in read(ROOT/"validation/predictions.csv")}
        pred=[]
        for t in read(ROOT/"builds/targets.csv"):
            s,c,h=t["sample_id"],t["cve"],t["sha256"]
            binary=ROOT/"builds"/t["path"]
            a,b,p,line=parent[s],stable[s],old[s],source[s]
            if any((r["sha256"],r["cve"])!=(h,c) for r in [a,b,p,line]) or sha(binary)!=h:
                raise ValueError("Target identities differ")
            matches=index.get((c,h),[])
            if any(binary.read_bytes()!=r[3] for r in matches):
                raise ValueError("Hash-only certificate")
            side={"fix":"Patched","pre":"Unpatched"}.get(matches[0][0],"") if matches else ""
            if (a["exact_artifact"] in ("Patched","Unpatched"))!=bool(side) or (side and a["exact_artifact"]!=side):
                raise ValueError("Independent full-byte check disagrees with primary output")
            base=p["prediction"]
            only_exact=(side or base) if base=="Inconclusive" else base
            cross=("Patched" if a["raw_function_proof"]=="True" or b["supports_repair"]=="True" else base) if base=="Inconclusive" else base
            all_cross="Patched" if base=="Inconclusive" and line["source_verdict"]=="Patched" else cross
            if base=="Inconclusive" and side=="Unpatched" and all_cross=="Patched":
                raise ValueError("Competing determinate exact-build and portable evidence")
            combined=all_cross if only_exact=="Inconclusive" else only_exact
            pred.append(dict(sample_id=s,cve=c,sha256=h,baseline=base,exact_artifact=side,
                             matching_reference="|".join(r[1]+"/"+r[2] for r in matches),
                             baseline_plus_exact=only_exact,baseline_plus_cross_raw_stable=cross,
                             baseline_plus_cross_all=all_cross,combined=combined))
        return pred


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--strip",type=Path,required=True)
    args=parser.parse_args()
    pred=verify_blind(args.strip)
    write(HERE/"independent_full_file_checks.csv",pred)
    gold={r["sample_id"]:r for r in read(ROOT/"builds/manifest.csv")}
    gate={r["sample_id"]:r["candidate"]=="1" for r in read(ROOT/"results/assessments.csv")}
    metrics=[]
    for col in ("baseline","baseline_plus_cross_raw_stable","baseline_plus_cross_all","baseline_plus_exact","combined"):
        count=Counter()
        for r in pred:
            s=r["sample_id"]
            if not gate[s]:
                continue
            g=gold[s]
            if (r["sha256"],r["cve"])!=(g["sha256"],g["cve"]) or g["state"] not in ("A","B"):
                raise ValueError("Score alignment failure")
            d=r[col]
            count[g["state"],d]+=1
            if r["baseline"]=="Inconclusive":
                count["formerly_unknown",d]+=1
        metrics.append(dict(method=col,closed_backports=count["B","Patched"],wrongly_closed=count["A","Patched"],
                            confirmed_unpatched=count["A","Unpatched"],unresolved=count["A","Inconclusive"]+count["B","Inconclusive"],
                            formerly_unknown_patched=count["formerly_unknown","Patched"],
                            formerly_unknown_unpatched=count["formerly_unknown","Unpatched"],
                            formerly_unknown_remaining=count["formerly_unknown","Inconclusive"]))
    write(HERE/"independent_method_check.csv",metrics)
    print(json.dumps(metrics))


if __name__=="__main__":
    main()
