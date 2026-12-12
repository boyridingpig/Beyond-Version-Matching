"""Replay the frozen positive-only fallback on the 30 existing Expat cases."""
import csv
import difflib
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "validation"), str(ROOT / "builds")]
import build
import verify

WIDTH = 4
OPPOSITE = {"O1": "O2", "O2": "O1"}


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def write_table(name, records):
    with (HERE / name).open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def index(tokens):
    out = defaultdict(list)
    for start in range(len(tokens) - WIDTH + 1):
        out[tokens[start:start + WIDTH]].append(start)
    return out


def substantive(pattern):
    """Require mixed mnemonics and actual non-stack data work."""
    if len({op for op, _ in pattern}) < 2:
        return False
    families = ("cmp", "cmn", "ccmp", "tst", "add", "sub", "and", "orr", "eor",
                "lsl", "lsr", "asr", "mul", "ldr", "str", "ldur", "stur", "csel", "cset")
    return any(op.startswith(families) and "sp" not in operands for op, operands in pattern)


def conditional(pattern):
    return any(mnemonic.startswith("b.") or mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}
               for mnemonic, _ in pattern)


def edit_windows(before, after):
    sides = [set(), set()]
    align = difflib.SequenceMatcher(None, before, after, autojunk=False)
    for operation, a, b, c, d in align.get_opcodes():
        if operation == "equal":
            continue
        for side, (seq, left, right) in enumerate(((before, a, b), (after, c, d))):
            # For a deletion junction the window must straddle the junction.
            stop = right if left < right else left
            for start in range(max(0, left - WIDTH + 1), min(len(seq) - WIDTH + 1, stop)):
                sides[side].add(seq[start:start + WIDTH])
    return sides


def load_reference_rows():
    found = {}
    alternative = ROOT / "experiments/reference_opt"
    for folder in [ROOT / "builds", alternative]:
        for r in rows(folder / "references.csv"):
            path = folder / r["path"]
            if verify.checksum(path) != r["sha256"] or build.sha(build.elf_text(path.read_bytes())) != r["text_sha256"]:
                raise ValueError("Broken reference binding")
            found[r["cve"], r["opt"], r["side"]] = dict(r, file=path)
    if set(found) != {(c, o, d) for c in verify.SYMBOLS for o in ("Os", "O1", "O2") for d in ("pre", "fix")}:
        raise ValueError("Unexpected or missing reference")
    return found


def make_model(reference_rows, cve, opt, name):
    pairs = [[reference_rows[cve, level, side] for side in ("pre", "fix")]
             for level in ("Os", OPPOSITE[opt])]
    model = {"training_files": [r for p in pairs for r in p], "usable": False}
    seqs = []
    for pair in pairs:
        seq = []
        for r in pair:
            inst, problem = verify.instructions(r["file"], name)
            if problem:
                return dict(model, problem="reference function unavailable")
            seq.append(tuple(t for _, t in inst))
        seqs.append(seq)
    indices = [[index(tokens) for tokens in seq] for seq in seqs]
    edits = [edit_windows(*seq) for seq in seqs]
    distinctive = []
    for side in (0, 1):
        positions = {}
        for pattern in edits[0][side] & edits[1][side]:
            if not substantive(pattern):
                continue
            left = indices[0][side].get(pattern, [])
            right = indices[1][side].get(pattern, [])
            if len(left) == len(right) == 1 and all(pattern not in idx[1-side] for idx in indices):
                positions[pattern] = (left[0], right[0])
        distinctive.append(positions)
    return dict(model, usable=True, old=distinctive[0], fix=distinctive[1], sequences=seqs)


def verdict(model, path, name, companion):
    digest = verify.checksum(path)
    text_digest = build.sha(build.elf_text(path.read_bytes()))
    file_hashes = {digest}
    if companion:
        file_hashes.add(verify.checksum(companion))
    answer = dict(stable_old=0, stable_fix=0, target_old=0, target_fix=0, ordered_pair=0,
                  whole_function="unavailable", reason="", supports_repair=False)
    if any(r["sha256"] in file_hashes or r["text_sha256"] == text_digest for r in model["training_files"]):
        return dict(answer, reason="target-reference ELF or section overlap")
    if not model["usable"]:
        return dict(answer, reason=model["problem"])
    answer.update(stable_old=len(model["old"]), stable_fix=len(model["fix"]))
    decoded, issue = verify.instructions(path, name, companion)
    if issue:
        return dict(answer, reason="target function unavailable")
    seq = tuple(t for _, t in decoded)
    exact = {side for pair in model["sequences"] for side, tokens in zip(("pre", "fix"), pair) if tokens == seq}
    answer["whole_function"] = "|".join(sorted(exact)) or "none"
    idx = index(seq)
    answer["target_old"] = len(idx.keys() & model["old"].keys())
    patterns = idx.keys() & model["fix"].keys()
    answer["target_fix"] = len(patterns)
    if answer["target_old"]:
        return dict(answer, reason="stable old counterevidence")
    candidates = [(pos, *model["fix"][pattern], conditional(pattern))
                  for pattern in patterns for pos in idx[pattern]]
    candidates.sort()
    for i, (t, a, b, branch) in enumerate(candidates):
        for tt, aa, bb, next_branch in candidates[i+1:]:
            if (branch or next_branch) and tt >= t + WIDTH and aa >= a + WIDTH and bb >= b + WIDTH:
                return dict(answer, ordered_pair=1, reason="two ordered exclusive repair witnesses", supports_repair=True)
    return dict(answer, reason="insufficient ordered stable repair witnesses")


def predict():
    reference_rows = load_reference_rows()
    base = {(r["sample_id"], r["cve"]): r for r in rows(ROOT / "validation/predictions.csv")}
    targets = rows(ROOT / "builds/targets.csv")
    models = {}
    targets_out = []
    for t in targets:
        cve, opt, sid = t["cve"], t["opt"], t["sample_id"]
        symbol, = verify.SYMBOLS[cve]
        key = (cve, opt)
        if key not in models:
            models[key] = make_model(reference_rows, cve, opt, symbol)
        path = verify.bound_file(t["path"])
        companion = verify.bound_file(t["unstripped_path"])
        old_record = base[sid, cve]
        if verify.checksum(path) != t["sha256"] or old_record["sha256"] != t["sha256"]:
            raise ValueError("Target not bound to archived blind prediction")
        trace = verdict(models[key], path, symbol, companion)
        old = old_record["prediction"]
        pred = "Patched" if old == "Inconclusive" and trace["supports_repair"] else old
        targets_out.append(dict(sample_id=sid, cve=cve, sha256=t["sha256"], target_opt=opt,
                                reference_opts="Os|"+OPPOSITE[opt], baseline=old, prediction=pred, **trace))
    write_table("blind_predictions.csv", targets_out)
    controls = []
    for (cve, opt), model in sorted(models.items()):
        name, = verify.SYMBOLS[cve]
        for side in ("pre", "fix"):
            r = reference_rows[cve, opt, side]
            trace = verdict(model, r["file"], name, None)
            controls.append(dict(cve=cve, heldout_opt=opt, heldout_side=side, sha256=r["sha256"], **trace))
    write_table("heldout_reference_controls.csv", controls)


def score():
    pred = rows(HERE / "blind_predictions.csv")
    gold = {(r["sample_id"], r["cve"]):r for r in rows(ROOT / "builds/manifest.csv")}
    if len(pred) != 30 or {(r["sample_id"],r["cve"]) for r in pred} != set(gold):
        raise ValueError("Invalid scoring cohort")
    c = Counter()
    for r in pred:
        g = gold[r["sample_id"], r["cve"]]
        if r["sha256"] != g["sha256"]:
            raise ValueError("Scoring identity mismatch")
        c[g["state"], r["baseline"], r["prediction"]] += 1
    ctrl = rows(HERE / "heldout_reference_controls.csv")
    report = {
        "protocol_sha256": hashlib.sha256((HERE/"protocol.md").read_bytes()).hexdigest(),
        "transitions_by_gold_state": [dict(state=s, baseline=a, prediction=b, count=n) for (s,a,b),n in sorted(c.items())],
        "controls": {side:dict(n=sum(r["heldout_side"]==side for r in ctrl),
                               excluded=sum(r["heldout_side"]==side and "overlap" in r["reason"] for r in ctrl),
                               repair_matches=sum(r["heldout_side"]==side and r["supports_repair"]=="True" for r in ctrl))
                     for side in ("pre","fix")},
    }
    (HERE/"summary.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report))


if __name__=="__main__":
    predict()
    score()
