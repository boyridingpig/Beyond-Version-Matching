"""Fixed-corpus comparison of two published similarity digests on raw functions."""
import csv
import hashlib
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from build_backend import CACHE, HERE, assemble, native, system_path

ROOT = HERE.parents[2]
sys.path.insert(0,str(ROOT/"validation"/".deps"))
from elftools.elf.elffile import ELFFile


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def save(name, records):
    with (HERE/name).open("w", encoding="utf-8", newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]))
        w.writeheader()
        w.writerows(records)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(path, companion, name, expected_sha):
    if sha(path.read_bytes()) != expected_sha:
        raise ValueError("ELF mismatch")
    with companion.open("rb") as f:
        elf=ELFFile(f)
        table=elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        candidates=set()
        for sym in (table.get_symbol_by_name(name) or []) if table else []:
            if sym["st_info"]["type"]=="STT_FUNC" and sym["st_size"]>0 and isinstance(sym["st_shndx"],int):
                candidates.add((sym["st_value"],sym["st_size"],sym["st_shndx"]))
        if len(candidates)!=1:
            return None
        addr,size,idx=candidates.pop()
        sec=elf.get_section(idx)
        name_sec,base,digest=sec.name,sec["sh_addr"],sha(sec.data())
    with path.open("rb") as f:
        elf=ELFFile(f)
        sec=elf.get_section_by_name(name_sec)
        if elf["e_machine"]!="EM_AARCH64" or not sec or sec["sh_addr"]!=base or sha(sec.data())!=digest:
            raise ValueError("Target symbol companion does not bind to the actual bytes")
        block=sec.data()
        start=addr-base
        if not 0<=start<start+size<=len(block):
            raise ValueError("Function boundary mismatch")
        return block[start:start+size]


def batch(exe, lines):
    if not lines:
        return []
    r=subprocess.run(exe,input="\n".join(lines)+"\n",capture_output=True,encoding="ascii",check=True)
    out=r.stdout.splitlines()
    if len(out)!=len(lines):
        raise ValueError("Unexpected native digest response size")
    return out


def predict(exe):
    functions={r["cve"]:r["primary_patch_function"] for r in json.loads((ROOT/"data/cases.json").read_text())}
    refs={}
    inputs={}
    for folder in (ROOT/"builds", ROOT/"experiments/reference_opt"):
        for r in rows(folder/"references.csv"):
            key=(r["cve"],r["side"],r["opt"])
            path=folder/r["path"]
            data=extract(path,path,functions[r["cve"]],r["sha256"])
            refs[key]=sha(data) if data is not None else None
            if data is not None:
                inputs[sha(data)]=data
    targets=rows(ROOT/"builds/targets.csv")
    target_funcs={}
    for r in targets:
        data=extract(ROOT/"builds"/r["path"], ROOT/"builds"/r["unstripped_path"],functions[r["cve"]],r["sha256"])
        target_funcs[r["sample_id"]]=sha(data) if data is not None else None
        if data is not None:
            inputs[sha(data)]=data
    if len(targets)!=30 or len(refs)!=30 or len(target_funcs)!=30:
        raise ValueError("Expected the fixed original study manifest")
    ids=sorted(inputs)
    native_hashes=batch(exe,["hash "+inputs[k].hex() for k in ids])
    digests={}
    for k,s in zip(ids,native_hashes):
        tlsh,ssdeep=s.split("\t")
        digests[k]={"TLSH":None if tlsh=="TNULL" else tlsh, "ssdeep":ssdeep}
    pairs=set()
    for t in targets:
        h=target_funcs[t["sample_id"]]
        if not h: continue
        for method in ("TLSH","ssdeep"):
            d=digests[h][method]
            if not d: continue
            for (c,side,opt),rh in refs.items():
                if c!=t["cve"] or not rh: continue
                rd=digests[rh][method]
                if rd: pairs.add((method,d,rd))
    pairs=sorted(pairs)
    distances=dict(zip(pairs,map(int,batch(exe,[" ".join(p) for p in pairs]))))
    for method,d,rd in pairs:
        if d==rd and distances[method,d,rd]!=(0 if method=="TLSH" else 100):
            raise ValueError("Native identity similarity failed")
    out=[]
    comparisons=[]
    for t in targets:
        c=t["cve"]
        h=target_funcs[t["sample_id"]]
        for method in ("TLSH","ssdeep"):
            scores={}
            for opt in ("Os","O1","O2"):
                before,after=[refs[c,side,opt] for side in ("pre","fix")]
                if not (h and before and after): continue
                q,p,f=[digests[k][method] for k in (h,before,after)]
                if not (q and p and f) or p==f: continue
                scores[opt]=(distances[method,q,p],distances[method,q,f])
                comparisons.append(dict(sample_id=t["sample_id"],cve=c,method=method,reference_opt=opt,
                    old_score=scores[opt][0],fixed_score=scores[opt][1],old_fn_sha256=before,fixed_fn_sha256=after))
            for setting,opts in (("cross_opt_Os",("Os",)),("all_profiles",("Os","O1","O2"))):
                avail=[o for o in opts if o in scores]
                old=fixed=""
                pred="Inconclusive"
                if not h:
                    why="function_not_localized"
                elif not digests[h][method]:
                    why="invalid_target_digest"
                elif not avail:
                    why="no_complete_distinguishable_reference_pair"
                else:
                    best=min if method=="TLSH" else max
                    old=best(scores[o][0] for o in avail)
                    fixed=best(scores[o][1] for o in avail)
                    if old==fixed:
                        why="tied_scores"
                    else:
                        pred="Patched" if best(old,fixed)==fixed else "Unpatched"
                        why="nearer_function_digest"
                out.append(dict(sample_id=t["sample_id"],cve=c,sha256=t["sha256"],function_sha256=h or "",
                    method=method,setting=setting,reference_opts="|".join(avail),old_score=old,fixed_score=fixed,
                    prediction=pred,reason=why))
    save("raw_comparisons.csv",comparisons)
    save("blind_predictions.csv",out)


def score():
    gold={(r["sample_id"],r["cve"]):r for r in rows(ROOT/"results/assessments.csv")}
    overlaps={(r["sample_id"],r["cve"]):r["full_file_identity"] for r in rows(ROOT/"experiments/alert_followup/all30.csv")}
    groups=defaultdict(list)
    joined=[]
    for r in rows(HERE/"blind_predictions.csv"):
        key=(r["sample_id"],r["cve"])
        g=gold[key]
        if g["sha256"]!=r["sha256"]: raise ValueError("Score alignment failure")
        new=dict(r,state=g["state"],candidate=g["candidate"],exact_whole_overlap=overlaps[key]!="Inconclusive")
        joined.append(new)
        for scope in ("all30", "alert20" if g["candidate"]=="1" else "upgrade10"):
            groups[r["method"],r["setting"],scope].append(new)
        if g["candidate"]=="1" and not new["exact_whole_overlap"]:
            groups[r["method"],r["setting"],"no_copy_alert4"].append(new)
    save("scored.csv",joined)
    summary=[]
    for (method,setting,scope),group in sorted(groups.items()):
        def n(state,decision):
            return sum(r["state"] in state and r["prediction"]==decision for r in group)
        summary.append(dict(method=method,setting=setting,scope=scope,n=len(group),backports=sum(r["state"]=="B" for r in group),
            backports_closed=n("B","Patched"),true_unpatched=sum(r["state"]=="A" for r in group),
            unsafe_closures=n("A","Patched"),unpatched_confirmed=n("A","Unpatched"),
            patched_marked_unpatched=n("BC","Unpatched"),upgrade_patched=n("C","Patched"),inconclusive=n("ABC","Inconclusive")))
    save("summary.csv",summary)
    for row in summary:
        if row["scope"]=="alert20": print(row)


if __name__=="__main__":
    exe=assemble() if "--build" in sys.argv or not (CACHE/"digest-backend").exists() else native([system_path(CACHE/"digest-backend")])
    predict(exe)
    score()
