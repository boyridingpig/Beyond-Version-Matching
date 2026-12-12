# Controlled Android native builds

The target unit is one Expat shared library paired with one CVE at one optimization level. Five CVEs, three code states, and two optimization levels produce 30 target rows and 22 distinct stripped ELF contents. Some release binaries serve multiple CVE rows. All targets are full AArch64 shared libraries linked against Bionic, Android API 34. Ten additional reference libraries use `-Os`, one at the fixing commit's parent and one at the fixing commit for each CVE.

## Sample generation

| State | Source | Version returned by the library |
|---|---|---|
| A | Old upstream release tag | Old release |
| B | Same tag plus the upstream commit's complete changes under `expat/lib`, applied cleanly | Old release |
| C | First fixed upstream release tag | New release |

`build.py` uses the three translation units in the AAOS module definition and the full platform `expat_config.h`. The controlled builds use NDK r27d Clang 18.0.4, API 34, plain `-O1` and `-O2`, and no sanitizer instrumentation. The platform blueprint specifies SDK 26, default platform compiler instrumentation, and Android integer and bounds sanitizers. The build script uses the platform's forced inclusion of `stdio.h` and `-fno-strict-aliasing`. It defines `XML_GE=1` for compatibility with the newer Expat inputs. These are controlled Android rebuilds. The official VNDK-v33 release artifact is preserved separately in `../data/aaos-vndk33-arm64`. [Pinned AAOS module](https://android.googlesource.com/platform/external/expat/+/ca7deb5c520590dc0be6eeb7db76ce6246a638c3/Android.bp) · [Platform configuration header](https://android.googlesource.com/platform/external/expat/+/ca7deb5c520590dc0be6eeb7db76ce6246a638c3/expat_config.h) · [Expat source](https://github.com/libexpat/libexpat)

All identifiers in `manifest.csv` are exact Git commits and SHA-256 digests. Its `version` comes from each target's source header, and the build verifies that the matching string survives stripping. `targets.csv` omits source and state labels. It includes the path to a local-symbol companion for recovering function boundaries where the validation protocol permits it. Every stripped target and its companion have byte-identical `.text`. Reference files have local symbols. `reproducibility.json` records byte-for-byte agreement for all 70 ELF files from two complete builds in separate output directories with the same host and toolchain.

## Rebuild

Use Python 3.9 or newer, Git, an Android NDK r27d supported host, and a populated upstream bare repository from `../data/collect_sources.py`. Run the following from this directory. [NDK r27d](https://github.com/android/ndk/releases/tag/r27d)

```sh
python build.py --ndk /path/to/android-ndk-r27d --output /path/to/fresh-output
```

Compare `manifest.csv`, `targets.csv`, and `references.csv` across runs. Paths in these files are relative to the output directory. The retained artifacts use the Windows x86-64 NDK distribution. Other hosts can compare their own digests after rebuilding.

## Benign runtime check

The runner loads each exact stripped ELF with `dlopen`, creates a parser, parses `<root><child/></root>`, verifies the two element names and two closing events, and calls `XML_ExpatVersion()`. All 30 target rows passed. The official VNDK-v33 prebuilt also passed and returned `expat_2.4.6`, matching its packaged header. The runtime check establishes that each library loads and processes this document. Vulnerability labels use source evidence. No CVE-specific input was executed. The Linux kernel was WSL2, with QEMU 7.2.22 user emulation and the Android 14 AArch64 Bionic dynamic linker and libraries. The recorded linker warning concerns missing device linker-namespace configuration in the emulated environment. This test does not exercise an AAOS image or a running automotive service.

The runner and its source are included as `smoke-arm64` and `smoke.c`. `smoke_results.json` contains the exit status, output, and runtime version for every tested file. The pinned Android runtime APEX and the Debian QEMU package hashes appear in `reproducibility.json`. [Android runtime APEX](https://android.googlesource.com/platform/prebuilts/runtime/+/refs/tags/android-14.0.0_r1/mainline/runtime/apex/com.android.runtime-arm64.apex) · [Debian QEMU binary package](https://deb.debian.org/debian/pool/main/q/qemu/qemu-user-static_7.2+dfsg-7+deb12u18+b3_amd64.deb)

To reproduce on x86-64 Linux, obtain `apex_payload.img` from the Android APEX ZIP. Use `debugfs -R "dump /bin/linker64 /path/to/runtime/linker64" apex_payload.img` and repeat for `/lib64/bionic/libc.so`, `libdl.so`, `libdl_android.so`, and `libm.so`, placing these files together in the runtime directory. Mark `linker64`, `smoke-arm64`, and QEMU executable. The Debian binary is available as `usr/bin/qemu-aarch64-static` in the extracted package.

```sh
python verify_smoke.py --qemu /path/to/qemu-aarch64-static --runtime /path/to/runtime
```

On Windows, add `--wsl Ubuntu-20.04` and pass Linux paths to QEMU and the extracted runtime. To rebuild the runner, export `expat.h` and `expat_external.h` from upstream `R_2_4_3:expat/lib`, then run the NDK's `clang --target=aarch64-linux-android34 -I/path/to/headers -O2 -Wall -Werror smoke.c -ldl -o smoke-arm64`.

## Upstream functional regression

Expat 2.4.3 ships `test_utf8_in_cdata_section`. It feeds the valid UTF-8 document `<doc><![CDATA[one é two]]></doc>` to the parser one byte at a time, splitting the two-byte encoding of `é` across API calls. The expected character-handler output is the exact UTF-8 string `one é two`. We compiled the release's original test function, setup and teardown, single-byte driver, character accumulator, oracle, and MiniCheck implementation. A small entry point registers this one test and checks the resolved shared-library path before execution. [Upstream test](https://github.com/libexpat/libexpat/blob/57c7da69b78e3698e112a6b5da19d5109b8232d1/expat/tests/runtests.c#L5951-L5962) · [Single-byte parse loop](https://github.com/libexpat/libexpat/blob/57c7da69b78e3698e112a6b5da19d5109b8232d1/expat/tests/runtests.c#L143-L162) · [Character-data oracle](https://github.com/libexpat/libexpat/blob/57c7da69b78e3698e112a6b5da19d5109b8232d1/expat/tests/runtests.c#L593-L608)

All 30 controlled target rows passed, including all 10 runs in each code state. Results apply to 22 unique binaries and one functional regression. Each row of `regression_results.csv` gives the target digest, test identity, exit status, test count, failure count, and driver digest. These measurements are independent of source-derived patch labels.

```sh
python verify_regression.py --ndk /path/to/android-ndk-r27d --qemu /path/to/qemu-aarch64-static --runtime /path/to/runtime
```

Omit `--ndk` to use the included `regression-arm64` driver. Windows uses the same optional `--wsl` argument as the smoke test.
