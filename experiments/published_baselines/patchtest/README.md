# BinXray on the frozen Expat cohort

Yifei Xu, Zhengzi Xu, Bihuan Chen, Fu Song, Yang Liu and Ting Liu introduced BinXray in *Patch Based Vulnerability Matching for Binary Programs*, ISSTA 2020. Given a pre-fix binary and a fixed binary, BinXray extracts changes to basic-block traces in the affected function and compares a target with the two sides. We ran the Python 2.7 matching engine from the authors' release with an adapted AArch64 disassembly front end. The authors describe their IDA Pro extraction and separate matching stages in the artifact instructions. [Paper](https://doi.org/10.1145/3395363.3397361) · [Author-hosted PDF](https://chenbihuan.github.io/paper/issta20-xu-binxray.pdf) · [Authors' code and instructions](https://sites.google.com/view/submission-for-issta-2020) · [Code archive](https://drive.google.com/open?id=1G4XZ-8sEVBRUryyA2PcRcxy2KGvSVSiS)

## Three-pair decision rule

This additional study-side aggregation was fixed before running the O1 reference against O2 targets and the O2 reference against O1 targets. For every target and location mode, run the original BinXray decision procedure independently against the `-Os`, `-O1`, and `-O2` pre-fix/fix reference pairs for that CVE. Use `fixed` or `unpatched` only if at least one pair produces that decision and every other decisive pair agrees. Abstentions and unavailable functions contribute no decision. Send disagreements and cases with zero decisions for review. Every target has the same three-reference-pair budget irrespective of its build optimization. This aggregation is a study adapter. The authors' classifier still operates on one pair at a time.

## What was measured

The evaluation uses the five pre-selected primary functions and 30 fixed `(CVE, ELF)` rows, with 22 distinct stripped contents. The identical 20 version alerts comprise ten original vulnerable builds (A) and ten backports retaining the vulnerable version string (B). The ten externally upgraded controls (C) were scored separately. All binaries are controlled Expat Android AArch64 builds. The extractor checks all manifest ELF digests. Predictions use opaque target IDs. Only `score.py` reads labels after verifying the saved decisions. This is a retrospective comparison on a known cohort. [Target manifest](../../../builds/targets.csv) · [Original reference pairs](../../../builds/references.csv) · [Additional O1/O2 pairs](../../reference_opt/references.csv)

The `stripped` variant uses exported symbols in the target ELF. The `companion` variant can additionally read local function boundaries from a build companion after verifying identical `.text` addresses and SHA-256. Both read instructions from the stripped artifact. As in the authors' procedure, the affected function is supplied. An inlined or otherwise unavailable out-of-line function yields an indeterminate result. No missing case is removed from the denominator.

**Front-end differences.** IDA Pro was unavailable. `extract_features.py` reconstructs basic blocks from Capstone 5.0.6 AArch64 disassembly, direct branch destinations, fallthrough and return edges. It emits labels for direct control transfers accepted by the authors' normalizer. The adapter cannot recover indirect jump-table destinations in `doProlog`. Each `doProlog` reference contains one indirect branch. IDA rendering, recovered edges and resulting scores may differ. An exact replication would require using the authors' IDA front end on these targets.

**Matching.** `run_matcher.py` verifies checksums for `bclass.py` and `compare.py`, constructs the authors' objects and connects the prepared features to their `read_func_info` input hook. The original `precess_bb`, `extract_sig`, `load_target_func` and `match_decision` execute under Python 2.7 without changes to their source, comparison logic, limits or thresholds. The raw author return string is in each pairwise CSV. `P` maps to `fixed` and `V` to `unpatched`. `NA too much diff` and `C can't tell` are engine abstentions. Boundary lookup failure is recorded separately. At `-O1`/`-O2` the `storeRawNames` references also lack a stand-alone symbol, and all six associated targets lack that symbol even with companions. The archive carries no separate LICENSE file, so this directory contains our adapters and results. Download the authors' four-file archive to reproduce the run.

## Results on the 20 version alerts

| Reference pair(s) per target | Target function boundaries | Backports correctly closed /10 | Vulnerable alerts incorrectly closed /10 | Vulnerable explicitly called unpatched /10 | Backports incorrectly called unpatched /10 | Indeterminate /20 |
|---|---|---:|---:|---:|---:|---:|
| `-Os` | Exported only | 4 | 0 | 5 | 1 | 10 |
| `-Os` | Companion-assisted | 4 | 0 | 5 | 1 | 10 |
| Known matching `-O1` or `-O2` | Exported only | 6 | 0 | 6 | 0 | 8 |
| Known matching `-O1` or `-O2` | Companion-assisted | 7 | 0 | 7 | 1 | 5 |
| All three, fixed agreement rule | Exported only | 5 | 0 | 5 | 0 | 10 |
| All three, fixed agreement rule | Companion-assisted | 6 | 0 | 6 | 1 | 7 |

The single `-Os` arm uses 10 reference rows across the five CVEs. The matching-optimization arm uses 20 across the cohort and receives the target optimization as supplementary information. Each of those arms tests one reference pair per target. The full-bank arm uses 30 reference rows over the five CVEs, with all three pairs applied to every target. The row subset with matching optimization from the independent O1 and O2 runs reproduces the `matched` arm. When `-O2` alone is used on both optimization levels, one genuine alert is incorrectly closed. It yields a disagreement and goes to review in the full-bank arm.

On the full bank, two of the 20 version alerts produced contradictory pairwise decisions in either location mode. A further eight alerts had zero decisions using exported symbols, and five had zero with companions. Of ten upgraded controls, the full-bank arm with companions identified five as fixed and left five indeterminate. The exported-only variant identified three as fixed and left seven indeterminate. `scores.csv` contains all states and budgets. Given the shared builds, small number of CVEs and adapted front end, these results apply to this corpus and configuration.

## Reproduction

1. Download the authors' archive and verify SHA-256 `5fdc275f52ac61f9c731b1962b5bd292359ecc1911fe369569fcf16b71e368b2`, then extract it into a working directory outside the study. It contains `code/bclass.py`, `code/compare.py`, `code/extract.py` and `code/run.py`.
2. Use Python 3 with `capstone==5.0.6` and `pyelftools==0.32` for the extractor. We used the dependencies installed in `validation/.deps` on Windows. For the matching engine we used Python 2.7.18 in WSL Ubuntu 20.04 with `networkx==2.2`, `editdistance==0.5.3`, and `matplotlib==2.2.5`. The run used `MPLBACKEND=Agg` and `PYTHONHASHSEED=0`.
3. The following commands assume the current directory is this `patchtest` directory, that `$work` is a scratch directory accessible to both runtimes and contains `code/`, and that the appropriate dependencies are available to each interpreter.

```sh
python3 extract_features.py "$work/features-os.json" --reference os
python3 extract_features.py "$work/features-matched.json" --reference matched
export MPLBACKEND=Agg PYTHONHASHSEED=0
python2 run_matcher.py "$work/code" "$work/features-os.json" predictions-os.csv
python2 run_matcher.py "$work/code" "$work/features-matched.json" predictions-matched.csv
python2 run_matcher.py "$work/code" "$work/features-matched.json" predictions-o1.csv --reference-opt O1
python2 run_matcher.py "$work/code" "$work/features-matched.json" predictions-o2.csv --reference-opt O2
python3 combine_pairs.py
python3 score.py
```

The scorer checks the five committed prediction digests before loading truth. Each output has 60 predictions (30 rows twice under the two location modes). The input feature SHA-256 digests for `os` and `matched` are `8f99b8ac8eda2f6af6e85e66feea4f63e97a623de61929bc62c38abddfc1dffd` and `473cb0cb0e203eba75c7431e5d9f93d6cdefe5f22e3813b14987d90237d9cf8f`.
