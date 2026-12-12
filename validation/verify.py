"""Offline, fixed-manifest classifier for the controlled Expat experiment."""
import csv
import difflib
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from time import perf_counter

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE / ".deps"))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from elftools.elf.elffile import ELFFile

WIDTH = 5
REG = re.compile(r"\b([xwqvdshb])\d+\b")
IMMEDIATE = re.compile(r"#-?(?:0x[0-9a-f]+|\d+)")
CONTROL = re.compile(r"^(?:b(?:\..+)?|bl|cbz|cbnz|tbz|tbnz|adr|adrp)$")


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instructions(path, symbol, companion=None):
    # A supplied symbol file can locate a function but never supplies its opcodes.
    with (companion or path).open("rb") as stream:
        symbol_elf = ELFFile(stream)
        section = symbol_elf.get_section_by_name(".symtab") or symbol_elf.get_section_by_name(".dynsym")
        if section is None:
            return [], "no symbol table"
        candidates = {(s["st_value"], s["st_size"], s["st_shndx"])
                      for s in section.get_symbol_by_name(symbol) or []
                      if s["st_size"] > 0 and isinstance(s["st_shndx"], int)}
        if len(candidates) != 1:
            return [], f"expected one defined symbol, found {len(candidates)}"
        address, size, index = next(iter(candidates))
        symbol_section = symbol_elf.get_section(index)
        section_name = symbol_section.name
        symbol_base = symbol_section["sh_addr"]
        if companion is not None:
            companion_digest = hashlib.sha256(symbol_section.data()).digest()
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.header.e_machine != "EM_AARCH64":
            return [], "unsupported architecture"
        containing = elf.get_section_by_name(section_name)
        if containing is None or containing["sh_addr"] != symbol_base:
            return [], "section incompatible with symbol map"
        data = containing.data()
        if companion is not None and hashlib.sha256(data).digest() != companion_digest:
            return [], "section hash mismatch with symbol map"
        start = address - containing["sh_addr"]
        if start < 0 or start + size > len(data):
            return [], "symbol outside target section"
        opcodes = data[start:start + size]
    output = []
    dis = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    for inst in dis.disasm(opcodes, address):
        operands = REG.sub(lambda m: m[1] + "R", inst.op_str)
        if CONTROL.fullmatch(inst.mnemonic):
            split = operands.rsplit(", ", 1)
            split[-1] = IMMEDIATE.sub("ADDR", split[-1])
            operands = ", ".join(split)
        output.append((inst.address, (inst.mnemonic, operands)))
    if len(output) * 4 != size:
        return [], "function did not decode in full"
    return output, ""


def windows(tokens):
    matches = defaultdict(list)
    for i in range(len(tokens) - WIDTH + 1):
        matches[tuple(tokens[i:i + WIDTH])].append(i)
    return matches


def candidate_windows(tokens, left, right, forbidden):
    stop = min(len(tokens) - WIDTH + 1, right if left < right else left)
    result = set()
    for i in range(max(0, left - WIDTH + 1), stop):
        candidate = tuple(tokens[i:i + WIDTH])
        if candidate not in forbidden:
            result.add(candidate)
    return result


def characterize(reference_a, reference_b):
    seq_a = [t for _, t in reference_a]
    seq_b = [t for _, t in reference_b]
    index_a, index_b = windows(seq_a), windows(seq_b)
    result = []
    for tag, a0, a1, b0, b1 in difflib.SequenceMatcher(
            a=seq_a, b=seq_b, autojunk=False).get_opcodes():
        if tag != "equal":
            result.append((candidate_windows(seq_a, a0, a1, index_b),
                           candidate_windows(seq_b, b0, b1, index_a)))
    return result


def support(regions, side, index, target):
    pointers, possible, last = [], [], -1
    for region in regions:
        starts = sorted({i for anchor in region[side] for i in index.get(anchor, ())})
        possible.append(bool(starts))
        offset = next((i for i in starts if i >= last), None)
        if offset is None:
            pointers.append(None)
        else:
            last = offset
            pointers.append(hex(target[offset][0]))
    return {"full": bool(regions) and all(p is not None for p in pointers),
            "hits": sum(possible), "witness_addresses": pointers}


def compare_symbol(target_file, name, regions, reference_problem, companion=None):
    out = {"symbol": name, "state": "Inconclusive"}
    if reference_problem:
        return dict(out, reason=reference_problem)
    if not regions:
        return dict(out, reason="no distinguishing reference edits")
    target, problem = instructions(target_file, name, companion)
    if problem:
        return dict(out, reason="target: " + problem)
    found = windows([t for _, t in target])
    old = support(regions, 0, found, target)
    repair = support(regions, 1, found, target)
    out.update(address=hex(target[0][0]), regions=len(regions), old=old, repair=repair)
    if old["full"] and repair["hits"] == 0:
        return dict(out, state="Unpatched", reason="ordered old anchors only")
    if repair["full"] and old["hits"] == 0:
        return dict(out, state="Patched", reason="ordered repair anchors only")
    return dict(out, reason="incomplete or conflicting local evidence")


def classify(path, references, companion=None):
    records = [compare_symbol(path, *r, companion=companion) for r in references]
    states = {r["state"] for r in records}
    decision = next(iter(states)) if len(states) == 1 else "Inconclusive"
    return decision, records


def bound_file(relative_name):
    path = (ROOT / "builds" / relative_name).resolve()
    path.relative_to((ROOT / "builds").resolve())
    if not path.is_file():
        raise FileNotFoundError(path)
    return path


SYMBOLS = {
    "CVE-2022-23852": ["XML_GetBuffer"],
    "CVE-2022-23990": ["doProlog"],
    "CVE-2022-25315": ["storeRawNames"],
    "CVE-2024-45490": ["XML_ParseBuffer"],
    "CVE-2024-50602": ["XML_StopParser"],
}


def load_rows(name):
    with (ROOT / "builds" / name).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def prep_reference(cve, ref_rows):
    ref_items = {r["side"]: r for r in ref_rows if r["cve"] == cve}
    before, after = [bound_file(ref_items[side]["path"]) for side in ("pre", "fix")]
    digests = [checksum(before), checksum(after)]
    if digests != [ref_items[side]["sha256"].lower() for side in ("pre", "fix")]:
        raise ValueError("reference manifest checksum mismatch")
    references = []
    for name in SYMBOLS[cve]:
        a, a_err = instructions(before, name)
        b, b_err = instructions(after, name)
        err = "; ".join(e for e in (a_err, b_err) if e)
        references.append((name, [] if err else characterize(a, b), err))
    return digests, references


def main():
    tasks = load_rows("targets.csv")
    ref_rows = load_rows("references.csv")
    evidence, predictions = [], []
    for cve in sorted(SYMBOLS):
        prep_start = perf_counter()
        reference_hashes, references = prep_reference(cve, ref_rows)
        prep = perf_counter() - prep_start
        for item in [t for t in tasks if t["cve"] == cve]:
            path = bound_file(item["path"])
            digest = checksum(path)
            companion = bound_file(item["unstripped_path"])
            if digest != item["sha256"].lower():
                raise ValueError("target manifest checksum mismatch")
            if digest in reference_hashes or checksum(companion) in reference_hashes:
                raise ValueError("forbidden direct target/reference hash overlap")
            start = perf_counter()
            decision, records = classify(path, references, companion)
            elapsed = perf_counter() - start
            predictions.append({"sample_id": item["sample_id"], "cve": cve,
                                "sha256": digest, "prediction": decision,
                                "reference_preparation_s": round(prep, 6),
                                "target_analysis_s": round(elapsed, 6)})
            evidence.append({"sample_id": item["sample_id"], "cve": cve,
                             "prediction": decision, "ref_before_sha256": reference_hashes[0],
                             "ref_after_sha256": reference_hashes[1], "symbols": records})
    if len(predictions) != len(tasks) or not predictions:
        raise ValueError("unmatched or empty benchmark tasks")
    with (HERE / "predictions.csv").open("w", newline="", encoding="utf-8") as stream:
        w = csv.DictWriter(stream, fieldnames=list(predictions[0]))
        w.writeheader()
        w.writerows(predictions)
    (HERE / "evidence.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
