"""Exercise the compiled Android libraries under Linux user-mode emulation and Android Bionic."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent


def run(argv):
    return subprocess.run([str(x) for x in argv], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--wsl", help="optional Windows WSL distribution name")
    args.add_argument("--qemu", required=True, help="absolute Linux path to qemu-aarch64")
    args.add_argument("--runtime", required=True, help="Linux directory containing linker64 and Bionic DSOs")
    opt = args.parse_args()
    prefix = ["wsl", "-d", opt.wsl, "--exec"] if opt.wsl else []

    def guest(path):
        if not opt.wsl:
            return str(path)
        x = run([*prefix, "wslpath", "-u", path])
        x.check_returncode()
        return x.stdout.strip()

    base = guest(HERE)
    tests = list(csv.DictReader((HERE / "manifest.csv").open(encoding="utf-8")))
    platform = HERE.parent / "data/aaos-vndk33-arm64/libexpat.so"
    if platform.exists():
        header = (platform.parent / "expat.h").read_text(encoding="utf-8")
        version = ".".join(re.search(r"#define XML_" + name + r"_VERSION\s+(\d+)", header)[1]
                           for name in ("MAJOR", "MINOR", "MICRO"))
        tests.append(dict(sample_id="release-vndk33-arm64", path="../data/aaos-vndk33-arm64/libexpat.so",
                          sha256=sha256(platform), version=version))
    results = []
    for test in tests:
        path = (HERE / test["path"]).resolve()
        if sha256(path) != test["sha256"]:
            raise ValueError(f"artifact digest mismatch for {path.name}")
        command = [*prefix, opt.qemu, "-cpu", "cortex-a53", "-E", f"LD_LIBRARY_PATH={opt.runtime}",
                   f"{opt.runtime}/linker64", f"{base}/smoke-arm64", f"{base}/{test['path']}"]
        p = run(command)
        expected = "expat_" + test["version"] + "\troot/child/\t2"
        results.append(dict(sample_id=test["sample_id"], sha256=test["sha256"], returncode=p.returncode,
                            observed=p.stdout.strip(), passed=p.returncode == 0 and p.stdout.strip() == expected,
                            stderr=p.stderr.strip()))
    qemu_version = run([*prefix, opt.qemu, "--version"])
    qemu_version.check_returncode()
    config = dict(qemu=qemu_version.stdout.splitlines()[0], cpu="cortex-a53",
                  android_runtime_tag="android-14.0.0_r1",
                  test_input="<root><child/></root>", runner_sha256=sha256(HERE / "smoke-arm64"))
    log = dict(environment=config, cases=results)
    (HERE / "smoke_results.json").write_text(json.dumps(log, indent=2) + "\n", encoding="utf-8")
    passed = sum(x["passed"] for x in results)
    print(f"{passed}/{len(results)} runtime checks passed")
    if passed < len(results):
        for row in results:
            if not row["passed"]:
                print(row)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
