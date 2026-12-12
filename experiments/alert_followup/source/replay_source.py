"""Check local published-repair provenance for this study's 30 pinned Android targets."""
import csv
import json
import sys
from collections import Counter
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path[:0]=[str(ROOT/"builds"),str(ROOT/"validation")]
import verify
import build


def read_csv(path):
    with path.open(encoding="utf-8-sig",newline="") as stream:
        return list(csv.DictReader(stream))


def save(name,items):
    with (HERE/name).open("w",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(items[0]))
        writer.writeheader()
        writer.writerows(items)


def reference_data():
    maps=json.loads((HERE/"reference_line_maps.json").read_text(encoding="utf-8"))
    result={}
    for base in (ROOT/"builds",ROOT/"experiments/reference_opt"):
        for r in read_csv(base/"references.csv"):
            cve,opt,side=r["cve"],r["opt"],r["side"]
            path=base/r["path"]
            m=maps[f"{cve}:{opt}:{side}"]
            if not verify.checksum(path)==r["sha256"]==m["reference_sha256"]:
                raise ValueError("Reference line table does not bind to the archived file")
            inst,error=verify.instructions(path,m["symbol"])
            tokens=tuple(t for _,t in inst)
            result[cve,opt,side]=(tokens,m["sites"] if not error and m["text_verified"] else [],r["text_sha256"])
    return result


def site_windows(tokens,marked,opposite):
    branches={i for i in marked if tokens[i][0].startswith("b.") or tokens[i][0] in ("cbz","cbnz","tbz","tbnz")}
    required=branches or set(marked)
    return {window for window,positions in verify.windows(tokens).items()
            if window not in opposite and any(any(i<=p<i+verify.WIDTH for p in required) for i in positions)}


def make_sites(ref,cve,target_opt):
    levels=("Os",{"O1":"O2","O2":"O1"}[target_opt])
    pairs=[[ref[cve,opt,side] for opt in levels] for side in ("pre","fix")]
    counts={len(sites) for pair in pairs for _,sites,_ in pair}
    if len(counts)!=1 or 0 in counts:
        return [],"reference cannot map all patch files or functions"
    n,=counts
    forbidden=[set().union(*(set(verify.windows(t)) for t,_,_ in pairs[1-s])) for s in (0,1)]
    groups=[]
    for h in range(n):
        sides=[[site_windows(t,sites[h]["instruction_indices"],forbidden[s]) for t,sites,_ in pair]
               for s,pair in enumerate(pairs)]
        groups.append(sides)
    return groups,""


def positions(g,idx):
    return {i for w in g for i in idx.get(w,())}


def predict():
    if build.sha((ROOT/"builds/targets.csv").read_bytes().replace(b"\r\n",b"\n")) != "0e6a475c74c2688f37bc7d3e3cc02a0f80e5b5f5bb2ec89e100e1103e0c029a5":
        raise ValueError("This experiment covers the archived 30 targets only")
    data=reference_data()
    features={(c,o):make_sites(data,c,o) for c in verify.SYMBOLS for o in ("O1","O2")}
    rows=[]
    for r in read_csv(ROOT/"builds/targets.csv"):
        cve,opt=r["cve"],r["opt"]
        f=verify.bound_file(r["path"])
        if verify.checksum(f)!=r["sha256"]:
            raise ValueError("Unexpected target file")
        groups,problem=features[cve,opt]
        name,=verify.SYMBOLS[cve]
        code,loc_error=verify.instructions(f,name,verify.bound_file(r["unstripped_path"]))
        if build.sha(build.elf_text(f.read_bytes())) in {v[2] for (c,l,s),v in data.items() if c==cve and l!=opt}:
            raise ValueError("Overlap of held-out reference and target text")
        target=verify.windows(tuple(t for _,t in code))
        fixed_support=0
        old_veto=False
        available=0
        for old,fixed in groups:
            left,right=(positions(g,target) for g in fixed)
            available+=int(all(fixed))
            fixed_support+=int(any(abs(x-y)<verify.WIDTH for x in left for y in right))
            old_veto |= any(positions(g,target) for g in old)
        if loc_error:
            reason="target function not localized"
        elif problem:
            reason=problem
        elif available!=len(groups):
            reason="at least one repair hunk lacks distinctive mapped windows in both references"
        elif old_veto:
            reason="old-side local counterevidence"
        elif fixed_support!=len(groups):
            reason="not all repair hunks supported in target by both references"
        else:
            reason="all repair hunks supported by both references, no old-side counterevidence"
        positive=bool(groups) and not loc_error and available==fixed_support==len(groups) and not old_veto
        rows.append(dict(sample_id=r["sample_id"],cve=cve,sha256=r["sha256"],target_opt=opt,
                         mapped_reference_hunks=len(groups),hunks_with_usable_fixed_templates=available,
                         hunks_with_joint_target_support=fixed_support,old_site_veto=int(old_veto),
                         source_verdict="Patched" if positive else "Inconclusive",reason=reason))
    save("blind_source.csv",rows)


def score():
    gold={(r["sample_id"],r["cve"]):r for r in read_csv(ROOT/"results/assessments.csv")}
    out=[]
    for b in read_csv(HERE/"blind_source.csv"):
        r=gold[b["sample_id"],b["cve"]]
        if r["sha256"]!=b["sha256"]:
            raise ValueError("Source assessment digest differs from gold record")
        combined=b["source_verdict"] if r["binary_evidence"]=="Inconclusive" else r["binary_evidence"]
        out.append(dict(b,state=r["state"],candidate=r["candidate"],original=r["binary_evidence"],combined=combined))
    save("scored_source.csv",out)
    print(dict(Counter((r["state"],r["combined"]) for r in out)))


if __name__=="__main__":
    predict()
    score()
