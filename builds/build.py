"""Build the controlled native corpus from pinned libexpat sources using Android NDK r27d."""
import argparse
import concurrent.futures
import csv
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
FIXTURES = [
    ("CVE-2022-23852", "R_2_4_3", "847a645152f5ebc10ac63b74b604d0c1a79fae40", "R_2_4_4"),
    ("CVE-2022-23990", "R_2_4_3", "ede41d1e186ed2aba88a06e84cac839b770af3a1", "R_2_4_4"),
    ("CVE-2022-25315", "R_2_4_4", "eb0362808b4f9f1e2345a0cf203b8cc196d776d9", "R_2_4_5"),
    ("CVE-2024-45490", "R_2_6_2", "5c1a31642e243f4870c0bd1f2afc7597976521bf", "R_2_6_3"),
    ("CVE-2024-50602", "R_2_6_3", "51c7019069b862e88d94ed228659e70bddd5de09", "R_2_6_4"),
]
TARGET = "aarch64-linux-android34"
FLAGS = ["-fPIC", "-g0", "-fno-strict-aliasing", "-DHAVE_EXPAT_CONFIG_H", "-DXML_GE=1",
         "-UWIN32_LEAN_AND_MEAN", "-include", "stdio.h"]
LINK_FLAGS = ["-shared", "-Wl,-z,defs", "-Wl,-soname,libexpat.so", "-Wl,--build-id=sha1"]
AOSP = "ca7deb5c520590dc0be6eeb7db76ce6246a638c3"
SOURCES = ["expat/lib/xmlparse.c", "expat/lib/xmlrole.c", "expat/lib/xmltok.c"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, cwd=None, payload=None):
    proc = subprocess.run([str(a) for a in args], cwd=cwd, input=payload, capture_output=True)
    if proc.returncode:
        raise RuntimeError(f"{args}: {proc.stderr.decode(errors='replace')}")
    return proc.stdout


def git(*args):
    return run(["git", "--git-dir", repo, *args])


def commit(ref):
    return git("rev-parse", ref + "^{commit}").decode().strip()


def elf_text(blob):
    if blob[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", blob, 16) != (3, 183):
        raise ValueError("expected AArch64 little-endian Android shared ELF")
    offset, = struct.unpack_from("<Q", blob, 40)
    entry_size, count, string_index = struct.unpack_from("<HHH", blob, 58)
    headers = [struct.unpack_from("<IIQQQQIIQQ", blob, offset + i * entry_size) for i in range(count)]
    _, _, _, _, start, size, *_ = headers[string_index]
    strings = blob[start:start + size]
    for name, _, _, _, start, size, *_ in headers:
        if strings[name:].split(b"\0", 1)[0] == b".text":
            return blob[start:start + size]
    raise ValueError("missing .text")


def version_at(directory):
    header = (directory / "expat/lib/expat.h").read_text(encoding="utf-8")
    return ".".join(re.search(r"^#\s*define\s+XML_" + key + r"_VERSION\s+(\d+)", header, re.M)[1]
                    for key in ("MAJOR", "MINOR", "MICRO"))


def build_one(task):
    cve, state, source, patch, opt = task
    is_target = state in ("A", "B", "C")
    sample_id = sha(f"native-v1/{cve}/{state}/{opt}".encode())[:12]
    with tempfile.TemporaryDirectory(prefix="expat-build-") as temp:
        root = pathlib.Path(temp)
        archive = git("archive", "--format=zip", source, "expat/lib")
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            package.extractall(root)
        if patch:
            diff = git("diff", patch + "^", patch, "--", "expat/lib")
            run(["git", "apply", "--no-index", "--whitespace=nowarn", "-"], root, diff)
        version = version_at(root)
        src = root / "expat/lib"
        source_sha = sha(b"".join(f.name.encode() + b"\0" + bytes.fromhex(sha(f.read_bytes()))
                                   for f in sorted(src.iterdir()) if f.suffix in (".h", ".c")))
        shutil.copyfile(HERE / "provenance/expat_config.h", root / "expat_config.h")
        original = root / "libexpat.so"
        run([clang, "--target=" + TARGET, "-" + opt, *FLAGS, "-I.", "-Iexpat/lib",
             *SOURCES, *LINK_FLAGS, "-o", original.name], root)
        blob = original.read_bytes()
        if b"expat_" + version.encode() + b"\0" not in blob:
            raise ValueError(f"missing built-in Expat version {version}")
        if is_target:
            sym = pathlib.Path("symbols", sample_id, "libexpat.so")
            path = pathlib.Path("targets", sample_id, "libexpat.so")
            (output / sym).parent.mkdir(parents=True, exist_ok=True)
            (output / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, output / sym)
            run([strip, "--strip-all", "-o", output / path, original])
            stripped = (output / path).read_bytes()
            if elf_text(blob) != elf_text(stripped):
                raise ValueError("stripping changed .text")
            if b"expat_" + version.encode() + b"\0" not in stripped:
                raise ValueError("no embedded version string in target")
            return dict(sample_id=sample_id, cve=cve, state=state, opt=opt, version=version,
                        path=path.as_posix(), sha256=sha(stripped), unstripped_path=sym.as_posix(),
                        unstripped_sha256=sha(blob), text_sha256=sha(elf_text(blob)), source_commit=source,
                        patch_commit=patch or "", library_source_sha256=source_sha)
        path = pathlib.Path("references", cve, state, "libexpat.so")
        (output / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, output / path)
        return dict(cve=cve, side=state, opt=opt, path=path.as_posix(), sha256=sha(blob),
                    source_commit=source, version=version, text_sha256=sha(elf_text(blob)),
                    library_source_sha256=source_sha)


def write_csv(name, rows, fields=None):
    with (output / name).open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(fp, fieldnames=fields or list(rows[0]), extrasaction="ignore",
                                lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=pathlib.Path, default=HERE.parent / "data/upstream.git")
    parser.add_argument("--ndk", type=pathlib.Path, default=os.environ.get("ANDROID_NDK_HOME"),
                        required="ANDROID_NDK_HOME" not in os.environ)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--output", type=pathlib.Path, default=HERE)
    args = parser.parse_args()
    repo = args.repo.resolve()
    output = args.output.resolve()
    ndk = args.ndk.resolve()
    bins = next((ndk / "toolchains/llvm/prebuilt").glob("*/bin"))
    suffix = ".exe" if os.name == "nt" else ""
    clang, strip = (bins / (name + suffix) for name in ("clang", "llvm-strip"))
    sources = [(c, commit(old), commit(fix), commit(new)) for c, old, fix, new in FIXTURES]
    controls = []
    for cve, old, fix, new in sources:
        if subprocess.run(["git", "--git-dir", repo, "merge-base", "--is-ancestor", fix, new]).returncode:
            raise ValueError(f"{new} does not include {fix}")
        if subprocess.run(["git", "--git-dir", repo, "merge-base", "--is-ancestor", fix, old]).returncode != 1:
            raise ValueError(f"{old} already includes {fix}, or Git query failed")
        for opt in ("O1", "O2"):
            controls.extend([(cve, "A", old, None, opt), (cve, "B", old, fix, opt),
                             (cve, "C", new, None, opt)])
        controls.extend([(cve, "pre", commit(fix + "^"), None, "Os"), (cve, "fix", fix, None, "Os")])
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(build_one, controls))
    targets = sorted((row for row in results if "state" in row), key=lambda r: r["sample_id"])
    references = [row for row in results if "side" in row]
    write_csv("manifest.csv", targets)
    write_csv("references.csv", references)
    write_csv("targets.csv", targets, ["sample_id", "cve", "opt", "path", "sha256", "unstripped_path"])
    environment = dict(target=TARGET, ndk=(ndk / "source.properties").read_text().splitlines(),
                       clang=run([clang, "--version"]).decode().splitlines()[0],
                       android_configuration_commit=AOSP, flags=FLAGS, link_flags=LINK_FLAGS,
                       source_translation_units=SOURCES, local_symbols_for_map=True,
                       config_sha256=sha((HERE / "provenance/expat_config.h").read_bytes()))
    (output / "environment.json").write_text(json.dumps(environment, indent=2) + "\n", encoding="utf-8")
    print(f"Built {len(targets)} target cases, {len(set(r['sha256'] for r in targets))} distinct target binaries, "
          f"and {len(references)} independently compiled reference binaries.")
