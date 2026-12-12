"""Recompile only the ten archived reference revisions under the two target optimizations."""
import argparse
import concurrent.futures
import csv
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0,str(ROOT/"builds"))
import build


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--ndk",type=Path,required=True)
    parser.add_argument("--repo",type=Path,default=ROOT/"data/upstream.git")
    args=parser.parse_args()
    ndk=args.ndk.resolve()
    if "27.3.13750724" not in (ndk/"source.properties").read_text():
        raise ValueError("The study uses NDK r27d")
    bins=next((ndk/"toolchains/llvm/prebuilt").glob("*/bin"))
    build.repo=args.repo.resolve()
    build.clang=bins/("clang.exe" if os.name=="nt" else "clang")
    with (ROOT/"builds/references.csv").open(encoding="utf-8") as f:
        original=list(csv.DictReader(f))
    out=[]
    for level in ("O1","O2"):
        build.output=HERE/level
        tasks=[(r["cve"],r["side"],r["source_commit"],None,level) for r in original]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            new=list(pool.map(build.build_one,tasks))
        for prev,ref in zip(original,new):
            if prev["library_source_sha256"]!=ref["library_source_sha256"]:
                raise ValueError("Unexpected reference source change")
            out.append(dict(ref,path=(Path(level)/ref["path"]).as_posix()))
    with (HERE/"references.csv").open("w",encoding="utf-8",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(out[0]))
        writer.writeheader()
        writer.writerows(out)
    print(f"Built {len(out)} references")


if __name__=="__main__":
    main()
