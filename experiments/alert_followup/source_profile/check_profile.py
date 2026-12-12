"""Same-profile local positive evidence on the fixed 30 target controls."""
import csv
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"source"))
import replay_source as source

verify=source.verify
build=source.build


def save(name, rows):
    with (HERE/name).open("w",encoding="utf-8",newline="") as f:
        out=csv.DictWriter(f,fieldnames=list(rows[0]))
        out.writeheader()
        out.writerows(rows)


def evidence(sites,tokens):
    target=set(verify.windows(tokens))
    return sum(bool(fixed & target) for _,fixed in sites), any(old & target for old,_ in sites)


def prepare(ref,cve,opt):
    if any((cve,opt,s) not in ref for s in ("pre","fix")):
        return [],"missing paired reference"
    old,old_sites,_=ref[cve,opt,"pre"]
    fix,fix_sites,_=ref[cve,opt,"fix"]
    if not old_sites or len(old_sites)!=len(fix_sites):
        return [],"a required file or reference function lacks line mapping"
    if old==fix:
        return [],"before and after normalized functions indistinguishable"
    old_index=set(verify.windows(old))
    fixed_index=set(verify.windows(fix))
    sites=[(source.site_windows(old,a["instruction_indices"],fixed_index),
            source.site_windows(fix,b["instruction_indices"],old_index)) for a,b in zip(old_sites,fix_sites)]
    if any(not fixed for _,fixed in sites):
        return sites,"missing fixed-only evidence at one or more change hunks"
    n,pre_veto=evidence(sites,old)
    m,fix_veto=evidence(sites,fix)
    if (n==len(sites) and not pre_veto) or m!=len(sites) or fix_veto:
        return sites,"reference control check failed"
    return sites,""


def main():
    if build.sha((ROOT/"builds/targets.csv").read_bytes().replace(b"\r\n",b"\n")) != "0e6a475c74c2688f37bc7d3e3cc02a0f80e5b5f5bb2ec89e100e1103e0c029a5":
        raise ValueError("Expected the original 30 target controls")
    refs=source.reference_data()
    meta={(r["cve"],r["opt"],r["side"]):r for r in source.read_csv(ROOT/"experiments/reference_opt/references.csv")}
    profiles={(c,o):prepare(refs,c,o) for c in verify.SYMBOLS for o in ("O1","O2")}
    controls=[]
    for (c,o),(sites,restriction) in profiles.items():
        olds,_,_=refs[c,o,"pre"]
        h,v=evidence(sites,olds)
        old_would_close=bool(sites) and not restriction and h==len(sites) and not v
        entry=dict(cve=c,reference_opt=o,old_reference_would_close=old_would_close)
        for label,source_side in (("missing_fix",None),("duplicate_old","pre"),("duplicate_fix","fix")):
            scratch=dict(refs)
            if source_side is None:
                del scratch[c,o,"fix"]
            else:
                scratch[c,o,"pre"]=scratch[c,o,"fix"]=scratch[c,o,source_side]
            _,rejected=prepare(scratch,c,o)
            if not rejected:
                raise ValueError("Degenerate paired references unexpectedly permitted")
            entry[label]=rejected
        if old_would_close:
            raise ValueError("Old pre-fix reference passed")
        controls.append(entry)
    save("reference_negative_controls.csv",controls)
    blind=[]
    for r in source.read_csv(ROOT/"builds/targets.csv"):
        cve,opt=r["cve"],r["opt"]
        sites,restriction=profiles[cve,opt]
        path=verify.bound_file(r["path"])
        companion=verify.bound_file(r["unstripped_path"])
        if verify.checksum(path)!=r["sha256"]:
            raise ValueError("Invalid target")
        digests={r["sha256"],verify.checksum(companion)}
        text_sha=build.sha(build.elf_text(path.read_bytes()))
        overlap=[s for s in ("pre","fix") if text_sha==meta[cve,opt,s]["text_sha256"] or meta[cve,opt,s]["sha256"] in digests]
        sym,=verify.SYMBOLS[cve]
        inst,err=verify.instructions(path,sym,companion)
        tokens=tuple(t for _,t in inst)
        whole="|".join(s for s in ("pre","fix") if tokens and tokens==refs[cve,opt,s][0]) or ("missing" if err else "none")
        n,old=evidence(sites,tokens)
        allows=False
        if overlap:
            reason="excluded: target matches reference ELF or full .text"
        elif restriction:
            reason=restriction
        elif err:
            reason="target has no usable function symbol"
        elif old:
            reason="old-site counterevidence"
        elif n!=len(sites):
            reason="not all source repair hunks have fixed-only witnesses in target"
        else:
            allows=True
            reason="all source repair hunks matched without old-site counterevidence"
        blind.append(dict(sample_id=r["sample_id"],cve=cve,target_opt=opt,sha256=r["sha256"],
                          reference_pre_sha256=meta[cve,opt,"pre"]["sha256"],reference_fix_sha256=meta[cve,opt,"fix"]["sha256"],
                          direct_overlap="|".join(overlap),whole_normalized_function=whole,hunks=len(sites),
                          hunks_with_target_support=n,old_veto=int(old),profile_verdict="Patched" if allows else "Inconclusive",reason=reason))
    save("blind_profile.csv",blind)
    archived={(r["sample_id"],r["cve"]):r for r in source.read_csv(ROOT/"results/assessments.csv")}
    scored=[]
    for b in source.read_csv(HERE/"blind_profile.csv"):
        orig=archived[b["sample_id"],b["cve"]]
        if b["sha256"]!=orig["sha256"]:
            raise ValueError("Mismatched target identity at scoring")
        final=b["profile_verdict"] if orig["binary_evidence"]=="Inconclusive" else orig["binary_evidence"]
        scored.append(dict(b,original=orig["binary_evidence"],state=orig["state"],candidate=orig["candidate"],combined=final))
    save("scored_profile.csv",scored)
    summary=[]
    for label,rows in [("all",scored),("no direct identity",[r for r in scored if not r["direct_overlap"]]),
                       ("no direct or whole function identity",[r for r in scored if not r["direct_overlap"] and r["whole_normalized_function"] in ("none","missing")])]:
        waiting=[r for r in rows if r["original"]=="Inconclusive" and r["candidate"]=="1"]
        new=[r for r in waiting if r["combined"]=="Patched"]
        summary.append(dict(scope=label,n=len(rows),unique_artifacts=len({r["sha256"] for r in rows}),
                            version_alerts=sum(r["candidate"]=="1" for r in rows),originally_waiting=len(waiting),
                            backported=sum(r["state"]=="B" for r in rows),originally_closed=sum(r["state"]=="B" and r["original"]=="Patched" for r in rows),
                            new_backport_closures=sum(r["state"]=="B" for r in new),unpatched=sum(r["state"]=="A" for r in rows),
                            wrongly_closed=sum(r["state"]=="A" and r["combined"]=="Patched" for r in rows)))
    save("comparison.csv",summary)
    print(summary)


if __name__=="__main__":
    main()
