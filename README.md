# Beyond Version Matching

Code and experimental data for *Beyond Version Matching: Validating SBOM-Based Vulnerability Alerts in Automotive Firmware*.

An upstream version may stay the same after a security fix is backported. This workflow binds a software bill of materials (SBOM) entry to an ELF binary, checks whether its version triggers a candidate CVE, and evaluates the patch state using applicable maintenance records, local instruction patterns, and exact matches to known builds.

## Reproduce the controlled experiment

From the repository root, run the following commands in a Python environment. The recorded experiment used Python 3.13.9. The repository includes the Android AArch64 binaries, reference builds, symbol companions, and frozen records used by these commands.

```sh
python -m pip install -r validation/requirements.txt
python run.py
python experiments/alert_followup/replay.py
python experiments/published_baselines/compare_alerts.py
```

1. `run.py` reproduces the original instruction-window check and validates its decisions against the archived checksum.
2. `experiments/alert_followup/replay.py` runs the additional checks, including exact reference matching, and regenerates the [Table 3 results](experiments/alert_followup/methods.csv). Read the row with scope `all20` and method `combined` for the full workflow.
3. `experiments/published_baselines/compare_alerts.py` rebuilds the [Table 4 comparison](experiments/published_baselines/local_comparison.csv) from the saved per-target decisions. The [single-reference experiment](experiments/published_baselines/reference_budget/README.md), [BinXray adapter](experiments/published_baselines/patchtest/README.md), and [similarity baselines](experiments/published_baselines/similarity/README.md) document how to regenerate those decisions and obtain their additional dependencies.

## Results

Five Expat CVEs, three patch states, and two target optimization levels yield 30 prespecified CVE–binary pairs across 22 distinct target binaries. Version matching raised 20 alerts. The other ten pairs were upgraded controls.

| Method and reference budget | Backport alerts closed / 10 | Unpatched alerts closed / 10 | Confirmed unpatched / 10 | Left for review / 20 |
| --- | ---: | ---: | ---: | ---: |
| Original instruction windows, one pair | 4 | 0 | 2 | 14 |
| Single-pair adaptation | 6 | 0 | 2 | 12 |
| Full workflow, three pairs | 8 | 0 | 8 | 4 |

All 16 decisive alerts in the full workflow had an exact same-CVE reference match. The four remaining alerts concerned CVE-2022-23990. The [per-target results](experiments/alert_followup/all30.csv) identify each artifact, its patch state, and its verdict.

## Released libraries and timing

- The [AAOS VNDK v33 build trace](data/aaos-vndk33-arm64/build-source-trace.json) links the public Expat prebuilt to its source revision. The instruction-window check left two alerts open, and the source revision lacked both fixes.
- The [Ubuntu package audit](experiments/ubuntu/README.md) examines four amd64 revisions of `libexpat1`. Package records supported closing five of eight [package–CVE alerts](experiments/ubuntu/paired_results.csv).
- The [timing protocol](experiments/cost/README.md) covers signature preparation from precompiled references and the per-target instruction-window check.

The [case manifest](data/cases.json) links the five CVEs to upstream fixes and releases. Expat license notices for the controlled fixtures are in [builds/provenance](builds/provenance/). The public Android prebuilt carries its own [notice](data/aaos-vndk33-arm64/NOTICE.txt).
