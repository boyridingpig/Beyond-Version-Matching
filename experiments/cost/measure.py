"""Time the archived offline Expat verifier on its original, hash-bound artifacts."""
import csv
import hashlib
import json
import os
import platform
import random
import statistics
import sys
from collections import defaultdict
from importlib.metadata import version
from pathlib import Path
from time import get_clock_info, perf_counter_ns

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[1]
sys.path.insert(0, str(ROOT / "validation"))
import verify

WARMUP = 2
MEASURED = 15
SEED = 20261211
VERIFIER_HASH = "98d316d92b01a3dee4a52cd5ba7d96b4ae8f94322dab092cad2785ca80750c50"


def key(row):
    return row["sample_id"], row["cve"]


def read_rows(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save_rows(path, rows):
    with (OUT / path).open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def fixed_inputs():
    template_file = ROOT / "validation/verify.py"
    if hashlib.sha256(template_file.read_bytes().replace(b"\r\n", b"\n")).hexdigest() != VERIFIER_HASH:
        raise ValueError("verifier differs from the frozen experiment")
    refs = verify.load_rows("references.csv")
    ref_hashes = {r["sha256"] for r in refs}
    tasks = verify.load_rows("targets.csv")
    labels = {key(r): r for r in verify.load_rows("manifest.csv")}
    archived = {key(r): r for r in json.loads((ROOT/"validation/evidence.json").read_text(encoding="utf-8"))}
    scores = {key(r): r for r in read_rows(ROOT / "results/assessments.csv")}
    if not (len(tasks) == len(set(map(key,tasks))) == len(labels) == len(archived) == len(scores) == 30
            and len(refs) == 10 and {r["opt"] for r in refs} == {"Os"}):
        raise ValueError("controlled benchmark inputs changed")
    for row in tasks:
        target = verify.bound_file(row["path"])
        companion = verify.bound_file(row["unstripped_path"])
        target_digest = verify.checksum(target)
        symbol_digest = verify.checksum(companion)
        if (target_digest != row["sha256"] or symbol_digest != labels[key(row)]["unstripped_sha256"]
                or {target_digest,symbol_digest} & ref_hashes):
            raise ValueError("input file binding or reference separation failed")
        row.update(target_path=target,companion_path=companion)
    return refs, tasks, archived, scores


def run_round_once(round_id, rng, refs, tasks, archived, scores):
    cv_order = sorted(verify.SYMBOLS)
    task_order = sorted(tasks, key=key)
    rng.shuffle(cv_order)
    rng.shuffle(task_order)
    stage = "warmup" if round_id <= WARMUP else "measured"
    prepared, prep_times, target_times = {}, [], []
    for order, cve in enumerate(cv_order, 1):
        start = perf_counter_ns()
        digests, template = verify.prep_reference(cve, refs)
        elapsed = perf_counter_ns() - start
        prepared[cve] = template
        prep_times.append(dict(stage=stage,round=round_id,order=order,cve=cve,
                               pre_sha256=digests[0],fix_sha256=digests[1],elapsed_ns=elapsed))
    for order, row in enumerate(task_order, 1):
        cve = row["cve"]
        template = prepared[cve]
        target = row["target_path"]
        companion = row["companion_path"]
        start = perf_counter_ns()
        decision, evidence = verify.classify(target, template, companion)
        elapsed = perf_counter_ns() - start
        prior = archived[key(row)]
        assessment = scores[key(row)]
        if (prior["prediction"] != decision or prior["symbols"] != evidence
                or assessment["binary_evidence"] != decision or assessment["sha256"] != row["sha256"]):
            raise ValueError(f"frozen evidence mismatch for {key(row)}")
        target_times.append(dict(stage=stage,round=round_id,order=order,sample_id=row["sample_id"],
                                 cve=cve,sha256=row["sha256"],opt=row["opt"],state=assessment["state"],
                                 candidate=assessment["candidate"],prediction=decision,verified=1,elapsed_ns=elapsed))
    return prep_times, target_times


def distribution(times_ns):
    times = [value / 1_000_000 for value in times_ns]
    q1, median, q3 = statistics.quantiles(times,n=4,method="inclusive")
    return dict(n=len(times),min_ms=min(times),q1_ms=q1,median_ms=median,q3_ms=q3,max_ms=max(times))


def summarize_units(data, fields):
    grouped = defaultdict(list)
    for row in data:
        if row["stage"] == "measured":
            grouped[tuple(row[k] for k in fields)].append(row["elapsed_ns"])
    if any(len(v) != MEASURED for v in grouped.values()):
        raise ValueError("incomplete measurements for a unit")
    return [dict(zip(fields,k),**distribution(grouped[k])) for k in sorted(grouped)]


def cpu_model():
    if os.name == "nt":
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as handle:
            return winreg.QueryValueEx(handle,"ProcessorNameString")[0].strip()
    return platform.processor() or platform.machine()


def main():
    refs, tasks, archived, scores = fixed_inputs()
    rng = random.Random(SEED)
    all_prep, all_targets = [], []
    for round_id in range(1, WARMUP + MEASURED + 1):
        prep, targets = run_round_once(round_id,rng,refs,tasks,archived,scores)
        all_prep.extend(prep)
        all_targets.extend(targets)
    prep_stats = summarize_units(all_prep,["cve","pre_sha256","fix_sha256"])
    target_stats = summarize_units(all_targets,["sample_id","cve","sha256","opt","state","candidate","prediction"])
    # Aggregate medians with equal weight per case (targets) or per CVE (reference construction).
    # The second distribution uses the same ns-to-ms conversion as the individual unit summaries.
    target_grand = distribution([s["median_ms"]*1_000_000 for s in target_stats])
    prep_grand = distribution([s["median_ms"]*1_000_000 for s in prep_stats])
    env = dict(os=f"{platform.system()} {platform.release()} {platform.version()}",architecture=platform.machine(),
               cpu=cpu_model(),logical_cpu_count=os.cpu_count(),python=platform.python_version(),
               capstone=version("capstone"),pyelftools=version("pyelftools"),
               clock=get_clock_info("perf_counter").implementation,
               clock_resolution_ns=get_clock_info("perf_counter").resolution*1_000_000_000)
    summary = dict(environment=env,verifier_sha256_lf=VERIFIER_HASH,seed=SEED,
                   warmup_rounds=WARMUP,measured_rounds=MEASURED,total_reference_measurements=len(all_prep),
                   total_target_measurements=len(all_targets),verified_predictions_with_evidence=len(all_targets),
                   unique_target_sha256=len({r["sha256"] for r in tasks}),
                   per_case_medians_ms=target_grand,per_cve_reference_medians_ms=prep_grand,
                   quantiles="linear interpolation at 0.25, 0.5, 0.75 of the sorted unit medians (inclusive)")
    save_rows("references_by_round.csv",all_prep)
    save_rows("targets_by_round.csv",all_targets)
    save_rows("references_by_cve.csv",prep_stats)
    save_rows("targets_by_case.csv",target_stats)
    (OUT/"summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(summary,indent=2))


if __name__=="__main__":
    main()
