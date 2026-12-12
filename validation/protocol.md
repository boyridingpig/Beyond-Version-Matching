# Binary-evidence protocol

Each benchmark input is a known Expat CVE and an Android AArch64 shared object. The unit is one CVE–artifact pair. Each CVE has a fixed list of affected functions taken from its upstream library fix. The controlled study supplies a separate symbol map (unstripped build companion). Check the containing section address and SHA-256 against the stripped target, then disassemble the target bytes. The field artifact has only its own available symbols. Build provenance, target version labels, file names, downstream source, and version strings are not classification features.

The two reference libraries for a CVE are the upstream repair commit and its first parent. References use size optimization (-Os). All test artifacts use -O1 or -O2, with unpatched, backported and upgraded source states derived from release tags. Refuse direct target/reference file hash overlap. References and targets still share upstream source history, toolchain family and ABI, so the experiment is controlled.

## Locked comparison

1. Disassemble each specified function. Normalize register numbers to register classes and replace addresses of direct branches and address-materialization instructions by symbolic operand markers. Retain instruction mnemonics, literal constants and ordinary memory offsets. No symbol/name is used as a patched/unpatched marker.
2. Align instruction-token sequences of the two references, forming separate edit regions. For each side of each edit, collect five-instruction windows overlapping the region, or straddling the junction for an insertion/deletion. Use only windows absent from the entire opposite reference function. This tests a local instruction pattern; it is not a semantic equivalence test.
3. In the localized target function, a side has full support only when at least one distinctive window for **every** edit region occurs in reference order. Return that side's classification only if no opposite-side distinctive window occurs. Missing evidence, conflicting evidence, missing functions and identical reference functions yield Inconclusive. All required functions must agree for a CVE result.
4. Record the symbol, addresses of matched windows, region counts, and classification reasons. Preserve the third outcome as-is; failed localization is not evidence that a vulnerability is absent. Output measures patch-state evidence, not reachability or exploitability.

This intentionally conservative prototype can abstain even when different builds implement the same check. Local behavior can also match by coincidence. It has no formal closure guarantee. The scoring script joins the independent controlled build labels to sealed predictions only after the verifier finishes.

## Reproduce the recorded run

From the study directory, use these commands after the 30 build records and ten references have been generated. On Unix, use the appropriate Python executable for your environment.

```sh
python -m pip install -r validation/requirements.txt
python validation/verify.py
python validation/field.py
python validation/score.py
```

`predictions.csv` contains the 30 independent patch-state judgments. `evidence.json` preserves their supporting region addresses and reasons. `scored.csv` joins predictions to build provenance. `scores.json` reports coverage, correctness on decided cases, and the resolved fraction of all cases separately. Among 24 located target functions, no entire normalized function equaled either reference. Six target functions could not be located by symbol. The separate field outputs cover the two version alerts on the pinned prebuilt and have no independent truth labels.

Timing in the prediction table includes target symbol lookup, section verification, disassembly and the evidence decision. It excludes reference preparation, initial whole-file manifest integrity checks, SBOM construction, file output, and human assessment. One host and one measured pass were used. Each repeated reference preparation time refers to a single computation shared by that CVE's six target cases.
