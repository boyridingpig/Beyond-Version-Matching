"""Examine reference-only compiler provenance for a change without its own line-table PCs."""
import argparse
import concurrent.futures
import csv
import io
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"source"))
import replay_source as source
from elftools.elf.elffile import ELFFile
from elftools.dwarf.locationlists import LocationEntry, LocationExpr, LocationParser

CVE="CVE-2022-23990"
DECL_LINE=5375
VARIABLE="nameLen"
FUNCTION="doProlog"


def save(name, rows):
    with (HERE/name).open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def inherited(die,key):
    for _ in range(8):
        if key in die.attributes:
            return die,die.attributes[key]
        origin=next((a for a in ("DW_AT_abstract_origin","DW_AT_specification") if a in die.attributes),None)
        if origin is None:
            break
        die=die.get_DIE_from_attribute(origin)
    return None,None


def name(die):
    _,attr=inherited(die,"DW_AT_name")
    return attr.value.decode(errors="replace") if attr else ""


def function_scope(die):
    parent=die.get_parent()
    while parent:
        if parent.tag in ("DW_TAG_subprogram","DW_TAG_inlined_subroutine"):
            return name(parent)
        parent=parent.get_parent()
    return ""


def variable_info(path):
    matches=[]
    with path.open("rb") as f:
        dw=ELFFile(f).get_dwarf_info()
        parser=LocationParser(dw.location_lists())
        for cu in dw.iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag!="DW_TAG_variable" or name(die)!=VARIABLE:
                    continue
                _,line=inherited(die,"DW_AT_decl_line")
                if line is None or line.value!=DECL_LINE or function_scope(die)!=FUNCTION:
                    continue
                origin,attr=inherited(die,"DW_AT_type")
                if not attr:
                    continue
                ty=origin.get_DIE_from_attribute("DW_AT_type")
                while ty.tag!="DW_TAG_base_type" and "DW_AT_type" in ty.attributes:
                    ty=ty.get_DIE_from_attribute("DW_AT_type")
                size=ty.attributes["DW_AT_byte_size"].value
                encoding=ty.attributes["DW_AT_encoding"].value
                locations=die.attributes.get("DW_AT_location")
                count=0
                kind="absent"
                if locations is not None:
                    loc=parser.parse_from_attribute(locations,cu["version"],die=die)
                    kind="expression" if isinstance(loc,LocationExpr) else "range list"
                    count=1 if isinstance(loc,LocationExpr) else sum(isinstance(e,LocationEntry) and bool(e.loc_expr) for e in loc)
                matches.append((size,encoding,count,kind))
    return matches


def run(job):
    r,base,compiler,repo=job
    with tempfile.TemporaryDirectory(prefix="expat-type-attestation-") as td:
        work=Path(td)
        archive=source.build.run(["git","--git-dir",repo,"archive","--format=zip",r["source_commit"],"expat/lib"])
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            z.extractall(work)
        shutil.copyfile(ROOT/"builds/provenance/expat_config.h",work/"expat_config.h")
        flags=[s for s in source.build.FLAGS if s!="-g0"]
        out=work/"libexpat.so"
        source.build.run([compiler,"--target="+source.build.TARGET,"-"+r["opt"],*flags,"-g","-gdwarf-4",
                          "-fdebug-compilation-dir=.","-I.","-Iexpat/lib",*source.build.SOURCES,*source.build.LINK_FLAGS,"-o",out.name],work)
        original=base/r["path"]
        archived_text=source.build.elf_text(original.read_bytes())
        if source.build.sha(archived_text)!=r["text_sha256"]:
            raise ValueError("Archived reference code digest differs from manifest")
        text_equal=archived_text==source.build.elf_text(out.read_bytes())
        m=variable_info(out)
        return dict(cve=CVE,opt=r["opt"],side=r["side"],source_commit=r["source_commit"],
                    archived_text_sha256=r["text_sha256"],full_dwarf_text_equal=int(text_equal),
                    variable_dies=len(m),distinct_type_sizes="|".join(map(str,sorted({x[0] for x in m}))),
                    dwarf_type_encoding="|".join(map(str,sorted({x[1] for x in m}))),
                    dies_with_location=sum(x[2]>0 for x in m),location_entries=sum(x[2] for x in m),
                    dwarf_location_form="|".join(sorted({x[3] for x in m})))


def target_coverage():
    refs=source.reference_data()
    out=[]
    for r in source.read_csv(ROOT/"builds/targets.csv"):
        if r["cve"]!=CVE:
            continue
        path,comp=(source.verify.bound_file(r[k]) for k in ("path","unstripped_path"))
        if source.verify.checksum(path)!=r["sha256"]:
            raise ValueError("Wrong target")
        with path.open("rb") as a, comp.open("rb") as b:
            debug_target=int(ELFFile(a).get_section_by_name(".debug_info") is not None)
            debug_comp=int(ELFFile(b).get_section_by_name(".debug_info") is not None)
        seq,error=source.verify.instructions(path,FUNCTION,comp)
        normalized=tuple(t for _,t in seq)
        direct="|".join(s for s in ("pre","fix") if normalized and normalized==refs[CVE,r["opt"],s][0])
        out.append(dict(sample_id=r["sample_id"],cve=CVE,opt=r["opt"],sha256=r["sha256"],
                        target_has_variable_debug=debug_target,companion_has_variable_debug=debug_comp,
                        function_located=int(not error),whole_normalized_function_identity=direct or "none",
                        semantic_certificate="not established"))
    save("target_feasibility.csv",out)


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--ndk",type=Path,help="Rebuild the six reference debug objects with Android NDK r27d")
    args=p.parse_args()
    if args.ndk:
        if "27.3.13750724" not in (args.ndk/"source.properties").read_text():
            raise ValueError("Expected the original r27d compiler")
        bins=next((args.ndk/"toolchains/llvm/prebuilt").glob("*/bin"))
        compiler=bins/("clang.exe" if (bins/"clang.exe").exists() else "clang")
        jobs=[(r,base,compiler,ROOT/"data/upstream.git") for base in (ROOT/"builds",ROOT/"experiments/reference_opt")
              for r in source.read_csv(base/"references.csv") if r["cve"]==CVE]
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            refs=list(pool.map(run,jobs))
        save("reference_feasibility.csv",refs)
    target_coverage()
    print("Source-level variable provenance is recorded separately from target-level evidence.")


if __name__=="__main__":
    main()
