# One binary reference pair per CVE

This is a reference-budget sensitivity run of our own method. Each of the five CVEs contributes one pre-fix ELF and one fix-side ELF, both built at `-Os`. All 30 target tasks use `-O1` or `-O2`. The prediction command only opens reference binaries named in [the original manifest](../../../builds/references.csv). The test environment uses NDK r27d, Capstone 5.0.6 and pyelftools 0.32. The original window verifier uses target companion symbols bound to the stripped target by a section digest. The semantic verifier reads exported functions from the stripped target.

From the study root, run

```text
python experiments/published_baselines/reference_budget/os_only.py predict --strip PATH_TO_NDK_R27D_LLVM_STRIP
python experiments/published_baselines/reference_budget/os_only.py score
```

The prediction step rebuilds the normalized whole-file hashes of the ten references and saves [the reference inventory](os_references.csv), [semantic controls](os_semantic_controls.csv) and [30 blinded decisions](blind_predictions.csv). The scoring step joins predictions to frozen labels and scores the 20 version-positive alerts. The ten corrected-version controls stay outside this denominator.

| Operating condition | Backport alerts closed / 10 | Unpatched alerts closed / 10 | Unpatched alerts confirmed / 10 | Review / 20 |
|---|---:|---:|---:|---:|
| Frozen procedure, branches restricted to those whose original reference requirements are met | 4 | 0 | 2 | 14 |
| Single-pair whole-file SHA-256 alone | 0 | 0 | 0 | 20 |
| Single-pair adaptation combining original windows, whole-file SHA-256 and the archived patch-specific semantic rule | 6 | 0 | 2 | 12 |
| Full three-pair procedure, from the [existing follow-up](../../alert_followup/methods.csv) | 8 | 0 | 8 | 4 |

The frozen generic multi-build rules and full-bank lookup require additional optimization levels. Under their original requirements, only the original window verifier can operate with one pair. The adaptation evaluates the existing semantic rule for CVE-2024-45490 on the single available pair. The unchanged pre/fix controls and all eleven masked or contradicted evidence controls behave as expected. Neither side of the single-pair hash lookup matches any target across the 30 tasks. The two additional correct closures on version-positive alerts come from the patch-specific rule, one per target optimization. Four target tasks across all 30 have semantic support, including two corrected-version controls.

The single-pair replay restricts the binary inputs at validation and prediction time. Development of the fixed semantic rule used knowledge from investigating this same corpus and an upstream source patch. An independent generalization estimate would require additional CVEs.
