"""Paired comparison on the fixed Expat corpus, with post-prediction scoring."""
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT/"builds"), str(ROOT/"validation")]
import build
import verify


def read_csv(path):
    with path.open(encoding="utf-8-sig",newline="") as stream:
        return list(csv.DictReader(stream))


def write_csv(name, rows):
    with (HERE/name).open("w",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def load_references():
    pairs={}
    for folder,rows in [(ROOT/"builds",read_csv(ROOT/"builds/references.csv")),(HERE,read_csv(HERE/"references.csv"))]:
        for r in rows:
            path=folder/r["path"]
            if verify.checksum(path)!=r["sha256"] or build.sha(build.elf_text(path.read_bytes()))!=r["text_sha256"]:
                raise ValueError(f"Unbound reference {path}")
            r=dict(r,file=path)
            pairs.setdefault((r["cve"],r["opt"]),{})[r["side"]]=r
    if len(pairs)!=15 or any(set(p)!={"pre","fix"} for p in pairs.values()):
        raise ValueError("Expected five CVEs and three complete reference settings")
    prepared={}
    for (cve,opt),pair in pairs.items():
        refs=[]
        sequences={}
        for name in verify.SYMBOLS[cve]:
            before, err_before=verify.instructions(pair["pre"]["file"],name)
            after, err_after=verify.instructions(pair["fix"]["file"],name)
            problem="; ".join(filter(None,[err_before,err_after]))
            refs.append((name,[] if problem else verify.characterize(before,after),problem))
            sequences[name]={side:tuple(token for _,token in value) for side,value in (("pre",before),("fix",after))}
        prepared[cve,opt]=(pair,refs,sequences)
    return prepared


def predict():
    prepared=load_references()
    targets=read_csv(ROOT/"builds/targets.csv")
    result=[]
    for t in targets:
        cve=t["cve"]
        path=verify.bound_file(t["path"])
        comp=verify.bound_file(t["unstripped_path"])
        if verify.checksum(path)!=t["sha256"]:
            raise ValueError("Target hash mismatch")
        target_text=build.sha(build.elf_text(path.read_bytes()))
        sym_digest=verify.checksum(comp)
        for condition,opt in (("original","Os"),("alternate",{"O1":"O2","O2":"O1"}[t["opt"]])):
            pair,refs,sequences=prepared[cve,opt]
            shared=[r["side"] for r in pair.values() if r["sha256"] in (t["sha256"],sym_digest) or r["text_sha256"]==target_text]
            case=dict(sample_id=t["sample_id"],cve=cve,condition=condition,target_opt=t["opt"],
                      reference_opt=opt,target_sha256=t["sha256"],before_sha256=pair["pre"]["sha256"],
                      after_sha256=pair["fix"]["sha256"],identical_elf_or_text="|".join(shared))
            same=set()
            available=True
            for name in verify.SYMBOLS[cve]:
                inst,problem=verify.instructions(path,name,comp)
                if problem:
                    available=False
                    continue
                tokens=tuple(token for _,token in inst)
                same.update(side for side,s in sequences[name].items() if s and s==tokens)
            case["whole_function_match"]="|".join(sorted(same)) or ("none" if available else "unavailable")
            if shared:
                decision="Excluded"
                reason="direct target/reference identity"
            else:
                decision,trace=verify.classify(path,refs,comp)
                reason=" | ".join(f"{item['symbol']}: {item['reason']}" for item in trace)
            result.append(dict(case,prediction=decision,reason=reason))
    write_csv("blind_predictions.csv",result)


def score():
    predictions=read_csv(HERE/"blind_predictions.csv")
    labels={(r["sample_id"],r["cve"]):r for r in read_csv(ROOT/"builds/manifest.csv")}
    frozen={(r["sample_id"],r["cve"]):r for r in read_csv(ROOT/"validation/predictions.csv")}
    paired={}
    for r in predictions:
        key=(r["sample_id"],r["cve"])
        if r["target_sha256"]!=labels[key]["sha256"] or r["target_sha256"]!=frozen[key]["sha256"]:
            raise ValueError("Inconsistent target identity")
        if r["condition"]=="original" and r["prediction"]!=frozen[key]["prediction"]:
            raise ValueError("Original decisions did not replicate")
        condition=paired.setdefault(key,{})
        if r["condition"] in condition:
            raise ValueError("Duplicate condition")
        condition[r["condition"]]=r
    if set(paired)!=set(labels) or len(paired)!=30:
        raise ValueError("Incomplete paired experiment")
    rows=[]
    for key,two in sorted(paired.items()):
        a,b=two["original"],two["alternate"]
        label=labels[key]
        truth="Unpatched" if label["state"]=="A" else "Patched"
        rows.append(dict(sample_id=key[0],cve=key[1],state=label["state"],truth=truth,opt=label["opt"],
                         original=a["prediction"],alternate=b["prediction"],
                         alternate_whole_function=b["whole_function_match"],eligible_pair=int("Excluded" not in (a["prediction"],b["prediction"]))))
    write_csv("paired_decisions.csv",rows)
    shared=[r for r in rows if r["eligible_pair"]]
    summaries=[]
    for group,members in [("all paired",shared),("no alternate whole-function equality",[r for r in shared if r["alternate_whole_function"] in ("none","unavailable")])]:
        for col in ("original","alternate"):
            c=Counter((r["state"],r[col]) for r in members)
            summaries.append(dict(group=group,reference=col,n=len(members),
                decided=sum(r[col] in ("Patched","Unpatched") for r in members),correct=sum(r[col]==r["truth"] for r in members),
                false_alerts=sum(r["state"]=="B" for r in members),false_alerts_closed=c["B","Patched"],
                truly_unpatched=sum(r["state"]=="A" for r in members),wrongly_closed=c["A","Patched"],
                unpatched_confirmed=c["A","Unpatched"],all_wrong=sum(r[col] in ("Patched","Unpatched") and r[col]!=r["truth"] for r in members)))
    write_csv("comparison.csv",summaries)
    transitions=Counter((r["original"],r["alternate"]) for r in shared)
    report=dict(total=len(rows),eligible=len(shared),excluded=len(rows)-len(shared),
                transitions=[dict(original=a,alternate=b,count=n) for (a,b),n in sorted(transitions.items())],
                alternate_whole_function=Counter(r["alternate_whole_function"] for r in shared))
    (HERE/"summary.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(summaries[:2],report)


if __name__=="__main__":
    predict()
    score()
