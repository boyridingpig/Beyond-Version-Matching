"""Audit duplicates and reference contrast in the fixed corpus, without reading target labels."""
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "validation"))
import verify
from elftools.elf.elffile import ELFFile


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=tuple(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def raw_function_id(path, name, companion):
    with companion.open("rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        candidates = set()
        if table is not None:
            for sym in table.get_symbol_by_name(name) or []:
                if (sym["st_info"]["type"] == "STT_FUNC" and isinstance(sym["st_shndx"], int)
                        and sym["st_size"] > 0):
                    candidates.add((sym["st_value"], sym["st_size"], sym["st_shndx"]))
        if len(candidates) != 1:
            return ""
        start, size, section_index = next(iter(candidates))
        section = elf.get_section(section_index)
        base, section_name, digest = section["sh_addr"], section.name, sha(section.data())
    with path.open("rb") as f:
        elf = ELFFile(f)
        section = elf.get_section_by_name(section_name)
        if section is None or section["sh_addr"] != base or sha(section.data()) != digest:
            raise ValueError("Symbol companion does not bind to target code")
        blob = section.data()
        pos = start - base
        if not 0 <= pos < pos + size <= len(blob):
            raise ValueError("Invalid function span")
        return sha(blob[pos:pos+size])


def extract(path, companion, cve):
    with path.open("rb") as f:
        text_sha = sha(ELFFile(f).get_section_by_name(".text").data())
    name, = verify.SYMBOLS[cve]
    return dict(elf=verify.checksum(path), companion=verify.checksum(companion),
                text=text_sha, function=raw_function_id(path, name, companion))


def main():
    refs = []
    for folder in (ROOT / "builds", ROOT / "experiments/reference_opt"):
        for r in read_csv(folder / "references.csv"):
            path = folder / r["path"]
            ids = extract(path, path, r["cve"])
            if ids["elf"] != r["sha256"] or ids["text"] != r["text_sha256"]:
                raise ValueError("Reference hash mismatch")
            refs.append(dict(cve=r["cve"], opt=r["opt"], side=r["side"],
                             source_commit=r["source_commit"], **ids))
    contrast = []
    for cve, opt in sorted({(r["cve"], r["opt"]) for r in refs}):
        pair = {r["side"]:r for r in refs if r["cve"] == cve and r["opt"] == opt}
        before, after = pair["pre"], pair["fix"]
        status = "missing symbol" if not before["function"] or not after["function"] else (
            "raw identical" if before["function"] == after["function"] else "raw distinct")
        contrast.append(dict(cve=cve, opt=opt, status=status, pre_function_sha256=before["function"],
                             fix_function_sha256=after["function"]))
    observations = []
    for t in read_csv(ROOT/"builds/targets.csv"):
        a = extract(verify.bound_file(t["path"]), verify.bound_file(t["unstripped_path"]), t["cve"])
        if a["elf"] != t["sha256"]:
            raise ValueError("Target hash mismatch")
        def overlaps(r):
            return r["elf"] in (a["elf"], a["companion"]) or r["text"] == a["text"]
        by_scope = dict(local_matched=[r for r in refs if r["cve"]==t["cve"] and r["opt"]==t["opt"]],
                        local_cross=[r for r in refs if r["cve"]==t["cve"] and r["opt"]!=t["opt"]],
                        unrelated_cve=[r for r in refs if r["cve"]!=t["cve"]])
        row = dict(sample_id=t["sample_id"], cve=t["cve"], opt=t["opt"], sha256=a["elf"], text_sha256=a["text"],
                   raw_target_function_sha256=a["function"])
        for scope, candidates in by_scope.items():
            row[scope+"_whole_elf_or_text"] = "|".join(sorted({r["cve"]+"/"+r["opt"]+"/"+r["side"] for r in candidates if overlaps(r)}))
            if scope != "unrelated_cve":
                row[scope+"_raw_function_without_whole_copy"] = "|".join(sorted({
                    r["opt"]+"/"+r["side"] for r in candidates if not overlaps(r) and a["function"] and a["function"] == r["function"]}))
        observations.append(row)
    write_csv(HERE/"reference_contrast.csv",contrast)
    write_csv(HERE/"blind_identity_audit.csv",observations)
    counts={key:sum(bool(x[key]) for x in observations) for key in observations[0]
            if key.endswith("whole_elf_or_text") or key.endswith("without_whole_copy")}
    print(json.dumps(dict(reference_rows=len(refs), reference_contrast=Counter(r["status"] for r in contrast),
                          blind_targets=len(observations), overlap_counts=counts)))


if __name__=="__main__":
    main()
