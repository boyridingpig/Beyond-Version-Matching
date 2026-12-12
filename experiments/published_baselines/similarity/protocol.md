# Frozen comparison protocol

We use **TLSH** (Oliver, Cheng and Chen, CTC 2013) and **ssdeep/CTPH** (Kornblum, DFRWS 2006) as published, architecture-independent byte-similarity baselines. We run the original implementations. Their papers define similarity digests, not a CVE decision policy.

Before inspecting scores, fix the following adapter. Read only the original 30 opaque target records, the fixed CVE-to-function map, and the pinned before/after reference ELFs. Extract the complete original raw function bytes. Symbol companions provide boundaries only after checking the same executable section address and SHA-256 in the supplied target. Do not normalize instructions, use code outside the function, or fall back to reading a version label.

Two reference settings are prespecified. **Cross-opt** uses only the original -Os reference pair against -O1/-O2 targets. **Full bank** uses the -Os, -O1 and -O2 pairs available to the updated method. For each method use only complete pairs with distinct old/fixed digests. The target's best score against each side is the minimum default TLSH distance (with length penalty) or maximum original ssdeep similarity. A strictly better side determines the prediction. Equal best scores, missing functions, no complete/distinguishable pairs, invalid digests, or a zero maximum ssdeep score produce Inconclusive. These are two-sided ranked comparators with no score margin tuned on labels.

Score only after writing blinded predictions. Report the same 20 version-positive cases, 10/10 denominators, 10 upgraded controls, and the four candidates without exact same-CVE whole-file overlap separately. Do not call these algorithms native patch-presence testers. A higher similarity to a repaired reference is not proof of patch semantics.
