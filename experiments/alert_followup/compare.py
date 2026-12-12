"""Merge blinded evidence first, then score once per original CVE--artifact pair."""
import csv
from collections import Counter
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
UNKNOWN="Inconclusive"


def load(path):
    with path.open(encoding="utf-8-sig",newline="") as f:
        return list(csv.DictReader(f))


def indexed(path):
    records=load(path)
    out={(r["sample_id"],r["cve"]):r for r in records}
    if len(out)!=len(records):
        raise ValueError(f"Repeated observation in {path}")
    return out


def save(name,rows):
    with (HERE/name).open("w",encoding="utf-8",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def positive(value):
    if value not in ("True","False"):
        raise ValueError(f"Invalid evidence value {value}")
    return value=="True"


def combine(baseline, local, identity=UNKNOWN):
    supported={v for v in (baseline,identity,"Patched" if local else UNKNOWN) if v!=UNKNOWN}
    return next(iter(supported)) if len(supported)==1 else UNKNOWN


def predict():
    tasks=indexed(ROOT/"builds/targets.csv")
    base=indexed(ROOT/"validation/predictions.csv")
    bank=indexed(HERE/"identity_blind.csv")
    stable=indexed(HERE/"stable/blind_predictions.csv")
    source=indexed(HERE/"source/blind_source.csv")
    profile=indexed(HERE/"source_profile/blind_profile.csv")
    sem=indexed(HERE/"semantic/blind_predictions.csv")
    tables=(base,bank,stable,source,profile,sem)
    if any(set(t)!=set(tasks) for t in tables):
        raise ValueError("Prediction keys differ from frozen 30-target manifest")
    out=[]
    for key,t in tasks.items():
        if any(x[key]["sha256"]!=t["sha256"] for x in tables):
            raise ValueError("Prediction bound to wrong artifact")
        baseline=base[key]["prediction"]
        identity=bank[key]["exact_artifact"]
        general=positive(bank[key]["raw_function_proof"]) or positive(stable[key]["supports_repair"]) or source[key]["source_verdict"]=="Patched"
        matched=profile[key]["profile_verdict"]=="Patched"
        semantic=positive(sem[key]["supports_repair"])
        local=general or matched or semantic
        if baseline!=UNKNOWN:
            route="original evidence"
        else:
            routes=[]
            if identity!=UNKNOWN:
                routes.append("exact full file: "+identity)
            if general:
                routes.append("cross-optimization local evidence")
            if matched:
                routes.append("source evidence at known optimization")
            if semantic:
                routes.append("patch-specific semantic certificate")
            route=" | ".join(routes) if routes else "insufficient evidence"
        out.append(dict(sample_id=key[0],cve=key[1],sha256=t["sha256"],baseline=baseline,
               generic_local=combine(baseline,general),matched_local=combine(baseline,general or matched),
               semantic_plus_baseline=combine(baseline,semantic),all_local=combine(baseline,local),
               full_file_plus_baseline=combine(baseline,False,identity),
               combined=combine(baseline,local,identity),full_file_identity=identity,
               semantic_certificate=semantic,evidence_route=route))
    save("blind_dispositions.csv",out)


def score():
    guesses=indexed(HERE/"blind_dispositions.csv")
    labels=indexed(ROOT/"results/assessments.csv")
    failures=indexed(HERE/"diagnosis.csv")
    if set(guesses)!=set(labels):
        raise ValueError("Missing observations")
    joined=[]
    for key,r in guesses.items():
        g=labels[key]
        if g["sha256"]!=r["sha256"] or g["binary_evidence"]!=r["baseline"]:
            raise ValueError("Frozen label or prediction identity changed")
        joined.append(dict(r,state=g["state"],opt=g["opt"],candidate=g["candidate"],
                           gold="Unpatched" if g["state"]=="A" else "Patched",
                           baseline_failure=failures[key]["failure"] if key in failures else ""))
    original14=[r for r in joined if r["candidate"]=="1" and r["baseline"]==UNKNOWN]
    if set(failures)!={(r["sample_id"],r["cve"]) for r in original14} or len(original14)!=14:
        raise ValueError("Incorrect unresolved-alert population")
    save("all30.csv",joined)
    save("followup14.csv",original14)
    eligible=[r for r in joined if r["candidate"]=="1"]
    if Counter(r["state"] for r in eligible)!={"A":10,"B":10}:
        raise ValueError("Changed denominator")
    methods=("baseline","generic_local","matched_local","semantic_plus_baseline","all_local","full_file_plus_baseline","combined")
    counts=[]
    for scope,members in [("all20",eligible),("exact match to a reference",[r for r in eligible if r["full_file_identity"]!=UNKNOWN]),
                          ("no exact match to any same-CVE reference",[r for r in eligible if r["full_file_identity"]==UNKNOWN])]:
        for method in methods:
            mat=Counter((r["state"],r[method]) for r in members)
            counts.append(dict(scope=scope,method=method,cases=len(members),
                backports=sum(r["state"]=="B" for r in members),backports_closed=mat["B","Patched"],
                unpatched=sum(r["state"]=="A" for r in members),wrongly_closed=mat["A","Patched"],
                old_confirmed=mat["A","Unpatched"],incorrectly_marked_old=mat["B","Unpatched"],
                review=sum(r[method]==UNKNOWN for r in members),
                extra_correct_closures=sum(r["state"]=="B" and r["baseline"]!= "Patched" and r[method]=="Patched" for r in members)))
    save("methods.csv",counts)
    for r in counts:
        if r["scope"]=="all20":
            print(r["method"],"backports closed",r["backports_closed"],"wrongly closed",r["wrongly_closed"],"review",r["review"])


if __name__=="__main__":
    predict()
    score()
