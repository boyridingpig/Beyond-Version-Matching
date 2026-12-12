"""Read-only guard attestation on the fixed Expat study manifest."""
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT/"validation"), str(ROOT/"builds")]
import build
import verify
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from elftools.elf.elffile import ELFFile

CVE = "CVE-2024-45490"
FN = "XML_ParseBuffer"
ERR = "XML_GetErrorCode"
STATUS = "XML_GetParsingStatus"
SOURCE = json.loads((HERE/"source_model.json").read_text())
ERRVAL = SOURCE["invalid_argument_enum"]
RETVAL = SOURCE["error_return_enum"]


class Abstain(ValueError):
    pass


def need(test, note):
    if not test:
        raise Abstain(note)


def rows(path):
    with path.open(encoding="utf-8-sig",newline="") as stream:
        return list(csv.DictReader(stream))


def save(name,records):
    with (HERE/name).open("w",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def exported(path):
    functions={}
    with path.open("rb") as stream:
        elf=ELFFile(stream)
        need(elf.header.e_machine=="EM_AARCH64","unsupported architecture")
        symtab=elf.get_section_by_name(".dynsym")
        for name in (ERR,STATUS,FN):
            syms=[s for s in (symtab.get_symbol_by_name(name) or []) if isinstance(s["st_shndx"],int) and s["st_size"]>0]
            need(len(syms)==1,"exported function unavailable")
            sym=syms[0];sec=elf.get_section(sym["st_shndx"]); start=sym["st_value"];off=start-sec["sh_addr"]
            need(0<=off<off+sym["st_size"]<=sec["sh_size"],"symbol outside section")
            blob=sec.data()[off:off+sym["st_size"]]
            inst={i.address:(i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN).disasm(blob,start)}
            need(len(inst)*4==len(blob),"incomplete symbol")
            functions[name]=(start,inst,hashlib.sha256(blob).hexdigest())
    return functions


def imm(s):
    need(s.startswith("#"),"unexpected constant")
    return int(s[1:],0)


def accessors(func):
    """Certify accessor layouts via their public return/copy paths."""
    start,err,_=func[ERR]
    op,args=err[start]; fields=args.split(", ")
    need(op=="cbz" and len(fields)==2 and fields[0]=="x0","ambiguous error accessor")
    null=imm(fields[1]); op,args=err.get(start+4,("",""))
    access=re.fullmatch(r"w0, \[x0, (#\w+)\]",args)
    need(op=="ldr" and access and err.get(start+8)==("ret",""),"error-field accessor unavailable")
    op,args=err.get(null,("",""))
    need(op=="mov" and args.startswith("w0, #") and imm(args.split(", ")[1])==ERRVAL and err.get(null+4)==("ret",""),
         "error enum is not corroborated")
    err_off=imm(access[1])
    start,stat,_=func[STATUS]
    for i,reg in ((0,"x0"),(4,"x1")):
        op,args=stat.get(start+i,("",""))
        need(op=="cbz" and args.startswith(reg+", #") and imm(args.split(", ")[1]) in stat,"ambiguous status accessor")
    op,args=stat.get(start+8,("",""))
    load=re.fullmatch(r"(x\d+), \[x0, (#\w+)\]",args)
    need(op=="ldr" and load and stat.get(start+12)==("str",load[1]+", [x1]") and stat.get(start+16)==("ret",""),
         "status-field accessor unavailable")
    status_off=imm(load[2]);need(status_off!=err_off,"ambiguous layout")
    return err_off,status_off


def run_path(function,case,err_off,status_off):
    pc,inst,_=function
    regs={f"x{i}":f"in{i}" for i in range(31)}
    saved=dict(regs); stack={}; sp=0; events={}; seen=set(); writes=0

    def reg(token):
        need(re.fullmatch(r"[wx](?:[0-9]|[12][0-9]|30)",token),"unknown register")
        return "x"+token[1:]

    def get(token):
        if token in ("wzr","xzr"):
            return 0
        if token=="sp":
            return ("sp",sp)
        if token.startswith("#"):
            return imm(token)
        return regs[reg(token)]

    def frame(op,operands):
        nonlocal sp
        m=re.fullmatch(r"(x\d+)(?:, (x\d+))?, \[sp(?:, (#-?\w+))?\](!)?(?:, (#\w+))?",operands)
        need(m and ((op in ("ldp","stp"))==(m[2] is not None)),"unsupported frame operation")
        slots=[m[1]]+([m[2]] if m[2] else [])
        delta=imm(m[3]) if m[3] else 0
        addr=sp+delta
        if m[4]:
            need(op=="stp" and delta<0 and sp==0,"unsupported frame entry")
            sp=addr
        for j,r in enumerate(slots):
            off=addr+8*j
            need(sp<=off and off+8<=0,"frame slot outside allocated stack")
            if op in ("stp","str"):
                need(off not in stack and r in saved and regs[r]==saved[r],"unexpected frame write")
                stack[off]=regs[r]
            else:
                need(off in stack,"unknown frame restore")
                regs[r]=stack.pop(off)
        if m[5]:
            need(op=="ldp","unexpected writeback")
            sp+=imm(m[5])

    while True:
        need(pc in inst and pc not in seen and len(seen)<64,"unknown or cyclic path")
        seen.add(pc); op,operands=inst[pc]; here=pc; pc+=4
        fields=operands.split(", ")
        if op in ("stp","str","ldp","ldr") and "[sp" in operands:
            frame(op,operands)
        elif op=="mov" and len(fields)==2:
            dst,src=fields
            if src[0] in "wx" and src not in ("wzr","xzr"):
                need(dst[0]==src[0],"unsupported register width conversion")
            val=get(src)
            # Narrowing the parser pointer or the frame address cannot preserve its identity.
            need(not (dst.startswith("w") and (val=="in0" or isinstance(val,tuple))),"narrowed pointer")
            regs[reg(dst)]=val
            if dst=="w0":
                events["return_assignment"]=here
        elif op=="cbz" and len(fields)==2 and fields[0].startswith("x") and get(fields[0])=="in0":
            need("nonnull" not in events,"duplicate parser check")
            events["nonnull"]=here
            if case=="null":
                pc=imm(fields[1])
        elif op in ("tbnz","tbz") and len(fields)==3:
            need("nonnull" in events and case!="null" and "guard" not in events and fields[0].startswith("w")
                 and get(fields[0])=="in1" and imm(fields[1])==31,"required argument guard unavailable")
            events["guard"]=here
            if (case=="error")== (op=="tbnz"):
                pc=imm(fields[2])
        elif op=="b" and len(fields)==1:
            pc=imm(fields[0])
        elif op in ("str","ldr"):
            m=re.fullmatch(r"(w(?:\d+|zr)), \[(x\d+), (#\w+)\]",operands)
            need(m and "guard" in events and get(m[2])=="in0","unexpected memory effect before/after guard")
            off=imm(m[3])
            if case=="normal":
                need(op=="ldr" and off==status_off and not writes,"ordinary continuation unavailable")
                events["ordinary"]=here
                return events
            need(case=="error" and op=="str" and off==err_off and get(m[1])==ERRVAL and not writes,
                 "required error-field effect missing")
            writes+=1; events["error_store"]=here
        elif op=="ret" and not operands:
            need("nonnull" in events and case!="normal" and writes==(1 if case=="error" else 0)
                 and regs["x0"]==RETVAL and sp==0 and not stack
                 and all(regs[f"x{i}"]==saved[f"x{i}"] for i in range(19,31)),
                 "required error return or restoration unavailable")
            events["return"]=here
            return events
        else:
            raise Abstain("unsupported observable path")


def check(func):
    try:
        e,s=accessors(func)
        null=run_path(func[FN],"null",e,s)
        err=run_path(func[FN],"error",e,s)
        ordinary=run_path(func[FN],"normal",e,s)
        need(null["nonnull"]==err["nonnull"]==ordinary["nonnull"] and err["guard"]==ordinary["guard"],
             "missing common dominating guard")
        return True, "all required paths and effects corroborated", {**err,"ordinary":ordinary["ordinary"]}
    except Abstain as exc:
        return False,str(exc),{}


def masked_checks(func,events):
    # In-memory missing/contradicted evidence; no patched binaries are produced.
    _,instructions,_=func[FN]
    guard,guard_args=instructions[events["guard"]]
    store,store_args=instructions[events["error_store"]]
    _,ordinary_field=accessors(func)
    changes=[("guard_hidden", FN,events["guard"],("opaque","")),
             ("guard_inverted",FN,events["guard"],None),
             ("wrong_argument_binding",FN,events["guard"],(guard,"w2, "+guard_args.split(", ",1)[1])),
             ("error_store_hidden",FN,events["error_store"],("opaque","")),
             ("wrong_field_value",FN,events["error_store"],(store,"wzr, "+store_args.split(", ",1)[1])),
             ("different_field",FN,events["error_store"],(store,re.sub(r"#\w+\]$",f"#{hex(ordinary_field)}]",store_args))),
             ("different_return_value",FN,events["return_assignment"],("mov","w0, #1")),
             ("error_return_hidden",FN,events["return"],("opaque","")),
             ("ordinary_continuation_hidden",FN,events["ordinary"],("opaque","")),
             ("error_accessor_hidden",ERR,func[ERR][0]+4,("opaque","")),
             ("status_accessor_hidden",STATUS,func[STATUS][0]+8,("opaque",""))]
    for name,fn,pos,replace in changes:
        start,original,digest=func[fn]
        modified=dict(original)
        if replace is None:
            op,args=original[pos]
            replace=({"tbz":"tbnz","tbnz":"tbz"}[op],args)
        modified[pos]=replace
        yield name,check({**func,fn:(start,modified,digest)})[0]


def refs():
    result={}
    for folder in (ROOT/"builds",ROOT/"experiments/reference_opt"):
        for r in rows(folder/"references.csv"):
            if r["cve"]!=CVE:
                continue
            path=folder/r["path"]
            if verify.checksum(path)!=r["sha256"] or build.sha(build.elf_text(path.read_bytes()))!=r["text_sha256"]:
                raise ValueError("reference hash mismatch")
            result[r["opt"],r["side"]]=dict(r,file=path)
    if set(result)!={(o,s) for o in ("Os","O1","O2") for s in ("pre","fix")}:
        raise ValueError("incomplete reference set")
    return result


def predict():
    bank=refs();controls=[];valid={}
    for (o,side),r in bank.items():
        func=exported(r["file"]);passed,reason,events=check(func)
        valid[o,side]=(passed==(side=="fix"))
        controls.append(dict(opt=o,side=side,sha256=r["sha256"],control="unmodified",supports_repair=passed,expected=side=="fix"))
        if side=="fix" and passed:
            for name,ok in masked_checks(func,events):
                controls.append(dict(opt=o,side=side,sha256=r["sha256"],control=name,supports_repair=ok,expected=False))
                valid[o,side] = valid[o,side] and not ok
    save("controls.csv",controls)
    old={(r["sample_id"],r["cve"]):r for r in rows(ROOT/"validation/predictions.csv")}
    blinded=[]
    for t in rows(ROOT/"builds/targets.csv"):
        key=t["sample_id"],t["cve"]
        if old[key]["sha256"]!=t["sha256"]:
            raise ValueError("baseline digest mismatch")
        baseline=old[key]["prediction"]; result=dict(sample_id=key[0],cve=key[1],sha256=t["sha256"],
            baseline=baseline,prediction=baseline,supports_repair=False,reason="outside single repair scope",exclude_overlap=False)
        if t["cve"]==CVE:
            path=verify.bound_file(t["path"]);sym=verify.bound_file(t["unstripped_path"]);digest=verify.checksum(path)
            if digest!=t["sha256"]:
                raise ValueError("invalid binding")
            hashes={digest,verify.checksum(sym)};txt=build.sha(build.elf_text(path.read_bytes()))
            training=[k for k in bank if k[0]!=t["opt"]]
            overlap=any(bank[k]["text_sha256"]==txt or bank[k]["sha256"] in hashes for k in training)
            if overlap:
                result.update(exclude_overlap=True,reason="cross-optimization training copy")
            elif not all(valid[k] for k in training):
                result["reason"]="reference controls failed"
            else:
                try:
                    ok,reason,_=check(exported(path))
                except Abstain as exc:
                    ok,reason=False,str(exc)
                result.update(supports_repair=ok,reason=reason)
                if ok and baseline=="Inconclusive":
                    result["prediction"]="Patched"
        blinded.append(result)
    save("blind_predictions.csv",blinded)


def audit():
    bank=refs();gold={(r["sample_id"],r["cve"]):r for r in rows(ROOT/"builds/manifest.csv")}
    counts=Counter();copies=[]; pred=rows(HERE/"blind_predictions.csv")
    if len(pred)!=30 or set(gold)!={(r["sample_id"],r["cve"]) for r in pred}:
        raise ValueError("incomplete cohort")
    for p in pred:
        g=gold[p["sample_id"],p["cve"]]
        if p["sha256"]!=g["sha256"]:
            raise ValueError("gold binding mismatch")
        counts[g["state"],p["baseline"],p["prediction"]]+=1
        if p["cve"]!=CVE:
            continue
        path=verify.bound_file(g["path"]);sym=verify.bound_file(g["unstripped_path"])
        raw=exported(path)[FN][2];inst,_=verify.instructions(path,FN)
        norm=tuple(tok for _,tok in inst)
        for (o,s),r in bank.items():
            rr,_=verify.instructions(r["file"],FN)
            copies.append(dict(sample_id=p["sample_id"],cve=CVE,state=g["state"],target_opt=g["opt"],reference_opt=o,
                reference_side=s,is_training=o!=g["opt"],elf_or_companion_equal=r["sha256"] in (p["sha256"],verify.checksum(sym)),
                text_equal=r["text_sha256"]==g["text_sha256"],parser_bytes_equal=raw==exported(r["file"])[FN][2],
                normalized_parser_equal=norm==tuple(tok for _,tok in rr)))
    save("copy_audit.csv",copies)
    report=dict(transitions=[dict(state=s,baseline=a,prediction=b,count=n) for (s,a,b),n in sorted(counts.items())],
                protocol_sha256=verify.checksum(HERE/"protocol.md"))
    (HERE/"summary.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report))


if __name__=="__main__":
    predict()
    audit()
