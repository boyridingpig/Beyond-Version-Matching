# Source and field evidence

`cases.json` lists the five Expat CVEs, the selected upstream release before each fix, the individual fix commit and its parent, the first fixed release, the primary function, and primary-source links. `advisories/` records the applicable Expat CPE entries from NVD with their exclusive version limits. All five code changes touch `expat/lib/xmlparse.c` upstream. One also updates the public error-code enumeration in `expat/lib/expat.h`.

| CVE | Primary function | Release before the fix | First fixed release | Fix |
| --- | --- | --- | --- | --- |
| CVE-2022-23852 | XML_GetBuffer | 2.4.3 | 2.4.4 | [847a6451](https://github.com/libexpat/libexpat/commit/847a645152f5ebc10ac63b74b604d0c1a79fae40) |
| CVE-2022-23990 | doProlog | 2.4.3 | 2.4.4 | [ede41d1e](https://github.com/libexpat/libexpat/commit/ede41d1e186ed2aba88a06e84cac839b770af3a1) |
| CVE-2022-25315 | storeRawNames | 2.4.4 | 2.4.5 | [eb036280](https://github.com/libexpat/libexpat/commit/eb0362808b4f9f1e2345a0cf203b8cc196d776d9) |
| CVE-2024-45490 | XML_ParseBuffer | 2.6.2 | 2.6.3 | [5c1a3164](https://github.com/libexpat/libexpat/commit/5c1a31642e243f4870c0bd1f2afc7597976521bf) |
| CVE-2024-50602 | XML_StopParser | 2.6.3 | 2.6.4 | [51c70190](https://github.com/libexpat/libexpat/commit/51c7019069b862e88d94ed228659e70bddd5de09) |

## Field artifact

The Automotive 14 LTS2 manifest pins a platform source project and a compatibility snapshot in separate directories. The source project's `METADATA` records Expat 2.5.0. The v33 snapshot contains the actual AArch64 shared object examined here. Its embedded string and its companion header both identify 2.4.6. The verified file hash, module definition, URLs and tree revisions are in `aaos-provenance.json`. [Automotive release manifest](https://android.googlesource.com/platform/manifest/+/1c172e0fc64b4b4bc9ac24c4c3d4a15fed431bda/default.xml) · [Platform source metadata](https://android.googlesource.com/platform/external/expat/+/ca7deb5c520590dc0be6eeb7db76ce6246a638c3/METADATA) · [AArch64 snapshot ELF](https://android.googlesource.com/platform/prebuilts/vndk/v33/+/f0e841891ac152ddd3e9db7552f5c905c10ffd3b/arm64/arch-arm64-armv8-a/shared/vndk-core/libexpat.so)

`aaos-vndk33-arm64/build-source-trace.json` records the independent source audit. The ELF matches the original AOSP snapshot-import Git object byte for byte. The import identifies VNDK build 10954093, the snapshot module map names `external/expat`, and the build manifest pins that project to commit `b8e99589`. The entire target source file in that commit is byte-identical to Expat's upstream release 2.4.6. It contains neither of the two later 2024 target guards. The scored detector must be run without access to these retrospective source labels. [Snapshot import](https://android.googlesource.com/platform/prebuilts/vndk/v33/+/ed7ede134401f09ef2fef1b1edcf789f35fee730) · [Build manifest](https://ci.android.com/builds/submitted/10954093/vndk/latest/raw/manifest_10954093.xml) · [Build-pinned source file](https://android.googlesource.com/platform/external/expat/+/b8e99589d7f6eb114331bd3808842c9fcb36db41/lib/xmlparse.c)

The study's field scope is one public AAOS-tagged compatibility binary. The original CI snapshot ZIP and its attestation archive returned HTTP 404 during collection. The audit establishes the recorded import and source history. Vehicle installation and runtime impact were outside the measurement.

## Reproduce collection

Run `python data/collect_sources.py` from the project directory with Git, Python 3.9+ and network access. The script checks both release headers, release notes, NVD bounds, commit ancestry, image architecture, SHA-256, and source identity. The upstream bare repository is a regenerable cache. Archived JSON files capture the records used for this experiment. A fresh query can reflect later NVD revisions.
