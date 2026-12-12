"""Run the released cve-bin-tool 3.4 Expat identity checker on the four archived ELF files."""
import argparse
from importlib.metadata import version
import json
from pathlib import Path
import re
import subprocess

from audit import HERE, deb_members, read_member, require, sha, write_csv
from cve_bin_tool.checkers.libexpat import LibexpatChecker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wsl", help="Invoke GNU strings inside this WSL distribution on Windows")
    parser.add_argument("--output", type=Path, default=HERE / "checker_identity.csv")
    args = parser.parse_args()
    require(version("cve-bin-tool") == "3.4", "Expected the exact midterm tool release")
    checker = LibexpatChecker()
    command = ["strings", "-a"]
    if args.wsl:
        command = ["wsl.exe", "-d", args.wsl, "--", *command]
    rows = []
    for item in json.loads((HERE / "provenance.json").read_text(encoding="utf-8"))["packages"]:
        package_path = HERE / "archive" / item["package"] / item["deb_url"].rsplit("/", 1)[1]
        deb = package_path.read_bytes()
        require(sha(deb) == item["deb_sha256"], "Archived package changed")
        loc, blob = read_member(deb_members(deb), re.compile(re.escape(item["elf_path"])), "data")
        require(sha(blob) == item["elf_sha256"], "ELF digest mismatch")
        strings = subprocess.run(command, input=blob, stdout=subprocess.PIPE, check=True).stdout.decode("utf-8", errors="replace")
        result = checker.get_version(strings, Path(loc).name)
        require(result.get("version") == item["upstream"], "Independent version readers disagree")
        rows.append(dict(package=item["package"], elf_sha256=item["elf_sha256"], tool="cve-bin-tool 3.4",
                         checker=type(checker).__name__, component="libexpat", match_kind=result["is_or_contains"],
                         reported_version=result["version"], agrees_with_embedded=True))
    write_csv(args.output, rows)
    print(f"{len(rows)} of {len(rows)} official packages matched the archived ELF version in the release checker.")


if __name__ == "__main__":
    main()
