"""Compile and execute one pinned, benign upstream Expat test against each stripped target."""
import argparse
import csv
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from verify_smoke import HERE, run, sha256

SOURCE = "57c7da69b78e3698e112a6b5da19d5109b8232d1"  # R_2_4_3
TEST = "test_utf8_in_cdata_section"
SOURCE_LINK = f"https://github.com/libexpat/libexpat/blob/{SOURCE}/expat/tests/runtests.c#L5951-L5962"


def between(text, first, after):
    start = text.index(first)
    return text[start:text.index(after, start + len(first))]


def compile_driver(ndk, repo, link_library):
    tool_bin = next((ndk / "toolchains/llvm/prebuilt").glob("*/bin"))
    clang = tool_bin / ("clang.exe" if os.name == "nt" else "clang")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        archive = subprocess.check_output(["git", "--git-dir", repo, "archive", "--format=zip",
                                           SOURCE, "expat/lib", "expat/tests"])
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            z.extractall(root)
        source = (root / "expat/tests/runtests.c").read_text(encoding="utf-8")
        # Pull the selected function and its helpers from the release without changing their bodies.
        sections = [
            between(source, "/* Run the Expat test suite", "static void\ntcase_add_test__ifdef_xml_dtd"),
            between(source, "static void\nbasic_setup", "#define xml_failure"),
            between(source, "static void XMLCALL\naccumulate_characters", "static void XMLCALL\naccumulate_attribute"),
            between(source, "static void\n_run_character_check", "static void\n_run_attribute_check"),
            between(source, f"START_TEST({TEST})", "END_TEST") + "END_TEST\n",
        ]
        (root / "selected_regression.h").write_text("\n".join(sections), encoding="utf-8")
        shutil.copyfile(HERE / "provenance/expat_config.h", root / "expat_config.h")
        shutil.copyfile(HERE / "regression.c", root / "regression.c")
        subprocess.run([clang, "--target=aarch64-linux-android34", "-O2", "-g0", "-I.", "-Iexpat/lib",
                        "-Iexpat/tests", "-include", "stdio.h", "regression.c", "expat/tests/chardata.c",
                        "expat/tests/minicheck.c", link_library, "-ldl", "-o", HERE / "regression-arm64"],
                       cwd=root, check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ndk", type=Path, help="compile or rebuild the test driver before executing")
    p.add_argument("--wsl")
    p.add_argument("--qemu", required=True)
    p.add_argument("--runtime", required=True)
    a = p.parse_args()
    with (HERE / "manifest.csv").open(encoding="utf-8") as src:
        tests = list(csv.DictReader(src))
    if a.ndk:
        compile_driver(a.ndk.resolve(), HERE.parent / "data/upstream.git", HERE / tests[0]["path"])
    prefix = ["wsl", "-d", a.wsl, "--exec"] if a.wsl else []
    if a.wsl:
        guest = run([*prefix, "wslpath", "-u", HERE])
        guest.check_returncode()
        base = guest.stdout.strip()
    else:
        base = str(HERE)
    driver_digest = sha256(HERE / "regression-arm64")
    results = []
    for rec in tests:
        relative = Path(rec["path"])
        if sha256(HERE / relative) != rec["sha256"]:
            raise ValueError(f"Target digest mismatch for {relative}")
        library_search = f"{base}/{relative.parent.as_posix()}:{a.runtime}"
        proc = run([*prefix, a.qemu, "-cpu", "cortex-a53", "-E", f"LD_LIBRARY_PATH={library_search}",
                    f"{a.runtime}/linker64", f"{base}/regression-arm64", f"{base}/{relative.as_posix()}"])
        expected = f"expat_{rec['version']}\t1\t0"
        results.append(dict(sample_id=rec["sample_id"], cve=rec["cve"], state=rec["state"], opt=rec["opt"],
                            target_sha256=rec["sha256"], test=TEST, passed=proc.returncode == 0 and
                            proc.stdout.strip() == expected, output=proc.stdout.strip(), exit=proc.returncode,
                            stderr=proc.stderr.strip(), runner_sha256=driver_digest, source=SOURCE_LINK))
    with (HERE / "regression_results.csv").open("w", encoding="utf-8", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=list(results[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(results)
    passed = sum(row["passed"] for row in results)
    print(f"{passed}/{len(results)} original upstream test executions passed")
    if passed != len(results):
        print(next(row for row in results if not row["passed"]))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
