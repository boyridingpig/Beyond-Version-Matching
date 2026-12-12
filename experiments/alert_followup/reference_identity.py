"""Exact reference matching for the immutable 5-CVE Android Expat study fixtures."""
import argparse
import csv
import json
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT/"validation"))
import verify
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64_const import ARM64_OP_IMM
from elftools.elf.elffile import ELFFile
from audit_reference_identity import extract, read_csv, write_csv


def source_catalog():
    cases={r["cve"]:r for r in json.loads((ROOT/"data/cases.json").read_text())}
    rows=[]
    for folder in (ROOT/"builds",ROOT/"experiments/reference_opt"):
        for r in read_csv(folder/"references.csv"):
            case=cases[r["cve"]]
            commit=case["fix_parent"] if r["side"]=="pre" else case["fix_commit"]
            path=folder/r["path"]
            if r["source_commit"]!=commit or verify.checksum(path)!=r["sha256"]:
                raise ValueError("Reference source or file identity mismatch")
            rows.append(dict(r,path=path.relative_to(ROOT).as_posix()))
    if len(rows)!=30 or len({(r["cve"],r["opt"],r["side"]) for r in rows})!=30:
        raise ValueError("Incomplete archived reference set")
    return rows


def rebuild_catalog(ndk):
    ndk=ndk.resolve()
    if "27.3.13750724" not in (ndk/"source.properties").read_text():
        raise ValueError("NDK revision mismatch")
    tools=[p for p in ndk.glob("toolchains/llvm/prebuilt/*/bin/llvm-strip*")
           if p.name in ("llvm-strip","llvm-strip.exe")]
    if len(tools)!=1:
        raise ValueError("Expected one NDK llvm-strip tool")
    rows=[]
    with tempfile.TemporaryDirectory(prefix="expat-ref-") as tmp:
        for r in source_catalog():
            dst=Path(tmp)/"libexpat.so"
            subprocess.run([tools[0],"--strip-all","-o",dst,ROOT/r["path"]],check=True)
            rows.append(dict(cve=r["cve"],opt=r["opt"],side=r["side"],source_commit=r["source_commit"],
                             ref_sha256=r["sha256"],stripped_sha256=verify.checksum(dst)))
    write_csv(HERE/"identity_catalog.csv",rows)


def bank_for(rows):
    expected={(opt,side) for opt in ("O1","O2","Os") for side in ("pre","fix")}
    if len(rows)!=6 or {(r["opt"],r["side"]) for r in rows}!=expected:
        return None
    sides=defaultdict(set)
    for r in rows:
        sides[r["side"]].add(r["stripped_sha256"])
    if sides["pre"] & sides["fix"]:
        return None
    return sides


def library_match(rows,digest):
    bank=bank_for(rows)
    if bank is None:
        return "Inconclusive"
    if digest in bank["fix"]:
        return "Patched"
    if digest in bank["pre"]:
        return "Unpatched"
    return "Inconclusive"


def self_contained(path,name):
    """Conservatively reject external branches, indirect calls and PC-relative data."""
    with path.open("rb") as f:
        elf=ELFFile(f)
        table=elf.get_section_by_name(".symtab")
        symbols=[s for s in (table.get_symbol_by_name(name) or []) if s["st_size"] and isinstance(s["st_shndx"],int)]
        if len(symbols)!=1:
            return False
        sym=symbols[0]
        sec=elf.get_section(sym["st_shndx"])
        lo,size=sym["st_value"],sym["st_size"]
        start=lo-sec["sh_addr"]
        code=sec.data()[start:start+size]
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
    decoder.detail=True
    instructions=list(decoder.disasm(code,lo))
    if not instructions or len(instructions)*4!=size:
        return False
    for ins in instructions:
        op=ins.mnemonic
        if op.startswith(("adr","bl","br","svc","hvc","smc","eret","drps")):
            return False
        if op in ("ldr","ldrsw","prfm") and ins.operands[-1].type==ARM64_OP_IMM:
            return False
        if op=="b" or op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            dest=ins.operands[-1]
            if dest.type!=ARM64_OP_IMM or not lo<=dest.imm<lo+size:
                return False
    return True


def function_attests(meta,refs):
    if not meta["function"] or len(refs)!=4:
        return False
    for r in refs:
        if not r["func"] or r["text_sha256"]==meta["text"] or r["sha256"] in (meta["elf"],meta["companion"]):
            return False
    old={r["func"] for r in refs if r["side"]=="pre"}
    fixed={r["func"] for r in refs if r["side"]=="fix"}
    if old & fixed:
        return False
    return any(r["side"]=="fix" and r["func"]==meta["function"] and r["self_contained"] for r in refs)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--rebuild-catalog",type=Path,metavar="NDK_R27D")
    args=parser.parse_args()
    if args.rebuild_catalog:
        rebuild_catalog(args.rebuild_catalog)
    canon=read_csv(HERE/"identity_catalog.csv")
    refs=source_catalog()
    keys={(r["cve"],r["opt"],r["side"],r["source_commit"],r["ref_sha256"]) for r in canon}
    if keys!={(r["cve"],r["opt"],r["side"],r["source_commit"],r["sha256"]) for r in refs} or len(canon)!=30:
        raise ValueError("Canonical digests do not bind to the fixed reference manifest")
    for r in refs:
        path=ROOT/r["path"]
        name,=verify.SYMBOLS[r["cve"]]
        r["func"]=extract(path,path,r["cve"])["function"]
        r["self_contained"]=bool(r["func"] and self_contained(path,name))
    tests=[]
    for cve in verify.SYMBOLS:
        rows=[r for r in canon if r["cve"]==cve]
        if bank_for(rows) is None:
            raise ValueError("Invalid source reference pair")
        before={r["opt"]:r for r in rows if r["side"]=="pre"}
        after={r["opt"]:r for r in rows if r["side"]=="fix"}
        for r in rows:
            digest=r["stripped_sha256"]
            expect="Patched" if r["side"]=="fix" else "Unpatched"
            actual=library_match(rows,digest)
            ambiguous=[dict(s,stripped_sha256=before[s["opt"]]["stripped_sha256"]) for s in rows]
            duplicated_fix=[dict(s,stripped_sha256=after[s["opt"]]["stripped_sha256"]) for s in rows]
            if actual!=expect or any(library_match(bad,digest)!="Inconclusive" for bad in (rows[:-1],ambiguous,duplicated_fix)):
                raise ValueError("Reference integrity control failed")
            tests.append(dict(cve=cve,opt=r["opt"],side=r["side"],expected=expect,complete=actual,
                              missing_pair="Inconclusive",both_old="Inconclusive",both_fixed="Inconclusive"))
    write_csv(HERE/"identity_controls.csv",tests)
    results=[]
    for t in verify.load_rows("targets.csv"):
        cve=t["cve"]
        target=verify.bound_file(t["path"])
        sym=verify.bound_file(t["unstripped_path"])
        meta=extract(target,sym,cve)
        if meta["elf"]!=t["sha256"]:
            raise ValueError("Opaque target digest mismatch")
        catalog=[r for r in canon if r["cve"]==cve]
        cross=[r for r in refs if r["cve"]==cve and r["opt"]!=t["opt"]]
        byte_match=library_match(catalog,meta["elf"])
        matched=[r for r in catalog if r["stripped_sha256"]==meta["elf"]]
        results.append(dict(sample_id=t["sample_id"],cve=cve,sha256=meta["elf"],raw_function_proof=function_attests(meta,cross),
                            exact_artifact=byte_match,reference_opt="|".join(r["opt"] for r in matched),
                            reference_commit="|".join(r["source_commit"] for r in matched)))
    write_csv(HERE/"identity_blind.csv",results)
    print("Verified catalog controls and classified 30 fixed targets.")


if __name__=="__main__":
    main()
