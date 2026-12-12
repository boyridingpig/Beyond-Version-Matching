"""Audit four specific Jammy package revisions against two published vendor fixes."""
import argparse
import csv
import hashlib
import io
import json
import lzma
import re
import subprocess
import tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen

import zstandard


HERE = Path(__file__).resolve().parent
STUDY = HERE.parents[1]
REVISIONS = (("0.3", "20240901"), ("0.4", "20240920"), ("0.5", "20250101"), ("0.9", "20261001"))
NOTICES = {"CVE-2024-45490": "USN-7000-2", "CVE-2024-50602": "USN-7145-1"}
SIGNER = "F6ECB3762474EDA9D21B7022871920D1991BC93C"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def get(url):
    with urlopen(Request(url, headers={"User-Agent": "AAOS-Expat-research/1"}), timeout=60) as response:
        return response.read()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(stanza):
    result = {}
    for line in stanza.splitlines():
        if line.startswith((" ", "\t")):
            result[key] += "\n" + line.strip()
        else:
            key, value = line.split(":", 1)
            result[key] = value.strip()
    return result


def record(index, name, version):
    records = [part for part in lzma.decompress(index).decode().split("\n\n")
               if part.startswith(f"Package: {name}\n") and f"\nVersion: {version}\n" in part]
    require(len(records) == 1, f"Package index lacks a unique {name} {version}")
    return fields(records[0]), records[0]


def verified_entry(entries, name, blob):
    matches = [line.split() for line in entries.splitlines() if line.strip() and line.split()[-1] == name]
    require(len(matches) == 1, "Missing or duplicate checksum for " + name)
    digest, size, _ = matches[0]
    require(sha(blob) == digest and len(blob) == int(size), "Content mismatch for " + name)


def deb_members(deb):
    require(deb.startswith(b"!<arch>\n"), "Invalid Debian ar package")
    pos = 8
    members = {}
    while pos < len(deb):
        header = deb[pos:pos + 60]
        require(header.endswith(b"`\n"), "Invalid ar header")
        name = header[:16].decode().strip().rstrip("/")
        size = int(header[48:58])
        members[name] = deb[pos + 60:pos + 60 + size]
        pos += 60 + size + size % 2
    return members


def read_member(content, name, prefix):
    selected = [(key, value) for key, value in content.items() if key.startswith(prefix + ".tar.")]
    require(len(selected) == 1, "Duplicate tar member")
    filename, data = selected[0]
    if filename.endswith(".zst"):
        with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)) as stream:
            data = stream.read()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        hits = [m for m in archive.getmembers() if m.isfile() and name.fullmatch(m.name)]
        require(len(hits) == 1, "Ambiguous tar entry: " + name.pattern)
        return hits[0].name, archive.extractfile(hits[0]).read()


def inspect_package(args, revision):
    suffix, day = revision
    version = "2.4.7-1ubuntu" + suffix
    base = f"https://snapshot.ubuntu.com/ubuntu/{day}T000000Z/"
    dist = "dists/jammy-security/"
    bi, si = "main/binary-amd64/Packages.xz", "main/source/Sources.xz"
    with ThreadPoolExecutor(max_workers=3) as pool:
        release, package_index, source_index = pool.map(get, [base + dist + name for name in ("InRelease", bi, si)])
    cmd = ["gpgv", "--keyring", args.keyring, "--status-fd", "1", "-"]
    if args.wsl:
        cmd = ["wsl.exe", "-d", args.wsl, "--", *cmd]
    verified = subprocess.run(cmd, input=release, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    signature = next(line for line in verified.stdout.decode().splitlines() if "[GNUPG:] VALIDSIG " + SIGNER in line)
    entries = release.decode().split("\nSHA256:\n", 1)[1].split("\n-----BEGIN", 1)[0]
    verified_entry(entries, bi, package_index)
    verified_entry(entries, si, source_index)
    metadata, binary_record = record(package_index, "libexpat1", version)
    source, source_record = record(source_index, "expat", version)
    require(metadata["Architecture"] == "amd64" and metadata["Source"] == "expat", "Unexpected package metadata")
    tar_name = "expat_" + version + ".debian.tar.xz"
    deb_url = base + metadata["Filename"]
    source_url = base + source["Directory"] + "/" + tar_name
    with ThreadPoolExecutor(max_workers=2) as pool:
        package, debian = pool.map(get, (deb_url, source_url))
    require(sha(package) == metadata["SHA256"] and len(package) == int(metadata["Size"]), "Deb checksum mismatch")
    verified_entry(source["Checksums-Sha256"], tar_name, debian)

    out = args.output / "archive" / version
    out.mkdir(parents=True, exist_ok=True)
    (out / "InRelease").write_bytes(release)
    (out / "binary-index.stanza").write_text(binary_record + "\n", encoding="utf-8")
    (out / "source-index.stanza").write_text(source_record + "\n", encoding="utf-8")
    (out / Path(metadata["Filename"]).name).write_bytes(package)
    members = deb_members(package)
    _, control = read_member(members, re.compile(r"(?:\./)?control"), "control")
    ctrl = fields(control.decode())
    require((ctrl["Package"], ctrl["Version"], ctrl["Architecture"], ctrl["Source"])
            == ("libexpat1", version, "amd64", "expat"), "Inner control mismatch")
    elf_path, elf = read_member(members, re.compile(r"(?:\./)?(?:usr/)?lib/x86_64-linux-gnu/libexpat\.so\.1\.\d+\.\d+"), "data")
    require(elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") == 62, "Unexpected ELF architecture")
    labels = set(m.decode() for m in re.findall(rb"expat_(\d+\.\d+\.\d+)\x00", elf))
    require(labels == {"2.4.7"}, "Unexpected embedded versions")

    with tarfile.open(fileobj=io.BytesIO(debian), mode="r:xz") as archive:
        series = archive.extractfile("debian/patches/series").read()
        patches = [line.split()[0] for line in series.decode().splitlines() if line.strip() and not line.lstrip().startswith("#")]
        selected = {}
        for cve in NOTICES:
            material = []
            for path in patches:
                if cve not in path:
                    continue
                diff = archive.extractfile("debian/patches/" + path).read()
                destination = [line[4:].decode().split("\t")[0].strip() for line in diff.splitlines()
                               if line.startswith(b"+++ ")]
                material.append(dict(filename=path, sha256=sha(diff), edits_library=any(p.endswith("lib/xmlparse.c") for p in destination)))
            selected[cve] = material
    (out / "series.txt").write_bytes(series)
    return dict(package=version, upstream=labels.pop(), arch=ctrl["Architecture"], elf_path=elf_path, elf_sha256=sha(elf),
                deb_sha256=sha(package), deb_url=deb_url, packaging_sha256=sha(debian), packaging_url=source_url,
                inrelease_url=base + dist + "InRelease", inrelease_sha256=sha(release), signature=signature.strip(),
                binary_index_sha256=sha(package_index), source_index_sha256=sha(source_index),
                patch_series_sha256=sha(series), patches=selected)


def revision_number(version):
    match = re.fullmatch(r"2\.4\.7-1ubuntu0\.(\d+)", version)
    require(match is not None, "Unsupported version outside fixed Jammy revision family")
    return int(match.group(1))


def releases(args):
    notices = {}
    for cve, usn in NOTICES.items():
        url = f"https://ubuntu.com/security/notices/{usn}.json"
        obj = json.loads(get(url))
        listed = [p["version"] for p in obj["release_packages"]["jammy"] if p["name"] == "libexpat1"]
        require(cve in obj["cves_ids"] and len(listed) == 1, "Notice lacks expected package or CVE")
        notices[cve] = dict(id=usn, url=url, published=obj["published"], jammy_fixed=listed[0], named_cves=obj["cves_ids"])
    return notices


def nvd_bound(cve):
    obj = json.loads((STUDY / "evidence" / (cve + ".json")).read_text(encoding="utf-8"))
    require(len(obj["vulnerabilities"]) == 1 and obj["vulnerabilities"][0]["cve"]["id"] == cve, "Unexpected NVD record")
    configs = obj["vulnerabilities"][0]["cve"]["configurations"]
    matches = [m for conf in configs for node in conf["nodes"] for m in node["cpeMatch"]
               if m["vulnerable"] and m["criteria"].startswith("cpe:2.3:a:libexpat_project:libexpat:")]
    require(len(matches) == 1 and set(k for k in matches[0] if k.startswith("version")) == {"versionEndExcluding"}, "Unsupported range")
    return matches[0]["versionEndExcluding"]


def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE)
    parser.add_argument("--keyring", default="/usr/share/keyrings/ubuntu-archive-keyring.gpg")
    parser.add_argument("--wsl", help="Invoke gpgv inside this WSL distribution on Windows")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    notices = releases(args)
    with ThreadPoolExecutor(max_workers=4) as pool:
        packages = list(pool.map(lambda revision: inspect_package(args, revision), REVISIONS))
    rows = []
    for package in packages:
        for cve, notice in notices.items():
            patches = package["patches"][cve]
            applied = [p["filename"] for p in patches if p["edits_library"]]
            fixed_by_notice = revision_number(package["package"]) >= revision_number(notice["jammy_fixed"])
            require(bool(applied) == fixed_by_notice, "Notice and active source patch series disagree")
            bound = nvd_bound(cve)
            matched = tuple(map(int, package["upstream"].split("."))) < tuple(map(int, bound.split(".")))
            rows.append(dict(package=package["package"], arch=package["arch"], elf_version=package["upstream"],
                             cve=cve, nvd_end_exclusive=bound, version_alert=matched,
                             jammy_first_fixed=notice["jammy_fixed"], active_library_patch_count=len(applied),
                             active_library_patches=";".join(applied), notice=notice["url"],
                             vendor_disposition="fixed" if fixed_by_notice else "predates_first_vendor_fix",
                             close_with_vendor_evidence=bool(matched and fixed_by_notice), elf_sha256=package["elf_sha256"]))
    write_csv(args.output / "paired_results.csv", rows)
    (args.output / "provenance.json").write_text(json.dumps(dict(notices=notices, packages=packages), indent=2) + "\n", encoding="utf-8")
    print(f"{len(packages)} signed-index-bound packages, {len(rows)} package/CVE observations, "
          f"{sum(r['version_alert'] for r in rows)} candidates, {sum(r['close_with_vendor_evidence'] for r in rows)} vendor-supported closures")


if __name__ == "__main__":
    main()
