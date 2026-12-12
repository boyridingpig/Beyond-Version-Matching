"""Bind line-table sites for six reference builds per CVE to the archived code."""
import argparse
import concurrent.futures
import csv
import io
import json
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "builds"), str(ROOT / "validation")]
import build
import verify
from elftools.elf.elffile import ELFFile


def read_csv(p):
    with p.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def hunks(commit):
    library_diff = build.git("diff", "--unified=0", "--no-ext-diff", commit+"^", commit, "--", "expat/lib")
    names = re.findall(rb"^\+\+\+ b/(.+)$", library_diff, re.M)
    if names != [b"expat/lib/xmlparse.c"]:
        # A header edit or a second translation unit has no supported line mapping.
        return []
    spans = re.findall(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@",library_diff,re.M)
    return [(int(x),int(n or b"1"),int(y),int(m or b"1")) for x,n,y,m in spans]


def line_intervals(elf_path):
    with elf_path.open("rb") as f:
        dwarf = ELFFile(f).get_dwarf_info()
        spans = []
        for cu in dwarf.iter_CUs():
            lines = dwarf.line_program_for_CU(cu)
            if not lines:
                continue
            prev = None
            names = [item.name.decode(errors="replace").replace(chr(92),"/").split("/")[-1]
                     for item in lines.header.file_entry]
            for entry in lines.get_entries():
                state=entry.state
                if state is None:
                    continue
                if prev is not None and names[prev.file-1]=="xmlparse.c" and prev.address<state.address:
                    spans.append((prev.address,state.address,prev.line))
                prev=None if state.end_sequence else state
    return spans


def reference_map(ref, archive_root, hunk_specs, compiler):
    archived = archive_root / ref["path"]
    symbol, = verify.SYMBOLS[ref["cve"]]
    code, absent = verify.instructions(archived,symbol)
    if verify.checksum(archived) != ref["sha256"]:
        raise ValueError("Archived reference file changed")
    with tempfile.TemporaryDirectory(prefix="expat-lines-") as tmp:
        work=Path(tmp)
        with zipfile.ZipFile(io.BytesIO(build.git("archive","--format=zip",ref["source_commit"],"expat/lib"))) as z:
            z.extractall(work)
        shutil.copyfile(build.HERE/"provenance/expat_config.h",work/"expat_config.h")
        flags=[f for f in build.FLAGS if f != "-g0"]
        executable=work/"libexpat.so"
        build.run([compiler,"--target="+build.TARGET,"-"+ref["opt"],*flags,"-gline-tables-only","-gdwarf-4",
                   "-fdebug-compilation-dir=.","-I.","-Iexpat/lib",*build.SOURCES,*build.LINK_FLAGS,
                   "-o",executable.name],work)
        a,b=build.elf_text(executable.read_bytes()),build.elf_text(archived.read_bytes())
        if a!=b:
            return dict(reference_sha256=ref["sha256"],text_verified=False,symbol=symbol,sites=[])
        debug_code, debug_error = verify.instructions(executable,symbol)
        if absent != debug_error or [t for _,t in code]!=[t for _,t in debug_code]:
            raise ValueError("Debug/archived symbol mapping differs")
        intervals=line_intervals(executable) if code else []
        sites=[]
        for old,n,new,m in hunk_specs:
            if ref["side"]=="pre" and n==0:
                lo,hi=old,old+1
            else:
                lo,count=(old,n) if ref["side"]=="pre" else (new,m)
                hi=lo+count-1
            hits=set()
            for start,end,line in intervals:
                if line is not None and lo<=line<=hi:
                    if debug_code:
                        base=debug_code[0][0]
                        for pc in range(max(start,base),min(end,base+4*len(debug_code)),4):
                            hits.add((pc-base)//4)
            sites.append(dict(lines=[lo,hi],instruction_indices=sorted(hits)))
    return dict(reference_sha256=ref["sha256"],text_verified=True,symbol=symbol,sites=sites)


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--ndk",type=Path,required=True)
    args=p.parse_args()
    if "27.3.13750724" not in (args.ndk/"source.properties").read_text():
        raise ValueError("Study requires the archived NDK r27d compiler")
    tool_bin=next((args.ndk/"toolchains/llvm/prebuilt").glob("*/bin"))
    compiler=tool_bin/("clang.exe" if (tool_bin/"clang.exe").exists() else "clang")
    build.repo=ROOT/"data/upstream.git"
    specs={r[0]:hunks(r[2]) for r in build.FIXTURES}
    inputs=[(r,base) for base in (ROOT/"builds",ROOT/"experiments/reference_opt")
            for r in read_csv(base/"references.csv")]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        maps=list(pool.map(lambda item: reference_map(*item,specs[item[0]["cve"]],compiler),inputs))
    data={f"{r['cve']}:{r['opt']}:{r['side']}":v for (r,_),v in zip(inputs,maps)}
    (HERE/"reference_line_maps.json").write_text(json.dumps(data,indent=1)+"\n",encoding="utf-8")
    print("Verified identical .text in",sum(v["text_verified"] for v in maps),"of",len(maps),"references")


if __name__=="__main__":
    main()
