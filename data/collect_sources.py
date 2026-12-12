"""Materialize the selected upstream and AAOS evidence for this case study."""

import base64
import hashlib
import json
import re
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path


DATA = Path(__file__).resolve().parent
REPO = DATA / "upstream.git"
UPSTREAM = "https://github.com/libexpat/libexpat"
TAG = "android-automotiveos-14.0.0_lts2"
GITILES = "https://android.googlesource.com/"
CASES = [
    ("CVE-2022-23852", "XML_GetBuffer", "847a6451", "2.4.3", "2.4.4"),
    ("CVE-2022-23990", "doProlog", "ede41d1e", "2.4.3", "2.4.4"),
    ("CVE-2022-25315", "storeRawNames", "eb036280", "2.4.4", "2.4.5"),
    ("CVE-2024-45490", "XML_ParseBuffer", "5c1a3164", "2.6.2", "2.6.3"),
    ("CVE-2024-50602", "XML_StopParser", "51c70190", "2.6.3", "2.6.4"),
]


def download(url):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            if attempt == 3 or error.code not in {429, 500, 502, 503, 504}:
                raise
            retry_after = error.headers.get("Retry-After", "")
            delay = int(retry_after) if retry_after.isdigit() else (30 if error.code == 429 else 2**attempt)
            time.sleep(delay)


def save_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def git(*args):
    return subprocess.check_output(["git", "--git-dir", str(REPO), *args])


def release_tag(version):
    return "R_" + version.replace(".", "_")


def commit(revision):
    return git("rev-parse", revision + "^{commit}").decode().strip()


def version_header(data):
    return ".".join(
        re.search(rb"#define XML_" + part + rb"_VERSION\s+(\d+)", data).group(1).decode()
        for part in [b"MAJOR", b"MINOR", b"MICRO"]
    )


def get_cases():
    if not REPO.is_dir():
        subprocess.run(["git", "clone", "--bare", "--filter=blob:none", UPSTREAM + ".git", str(REPO)], check=True)
    advisory_dir = DATA / "advisories"
    advisory_dir.mkdir(exist_ok=True)
    rows = []
    for cve, function, short_fix, old_version, fixed_version in CASES:
        old_tag = release_tag(old_version)
        fixed_tag = release_tag(fixed_version)
        fix = commit(short_fix)
        parent = commit(fix + "^")
        nvd_api = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve
        nvd = json.loads(download(nvd_api))["vulnerabilities"][0]["cve"]
        ranges = [
            item
            for group in nvd.get("configurations", [])
            for node in group.get("nodes", [])
            for item in node.get("cpeMatch", [])
            if item["vulnerable"] and item["criteria"].split(":")[4] in {"libexpat", "expat"}
        ]
        assert any(x.get("versionEndExcluding") == fixed_version for x in ranges), (cve, ranges)
        save_json(advisory_dir / f"{cve}.json", {
            "source": nvd_api, "id": cve, "nvd_last_modified": nvd["lastModified"],
            "en_description": next(a["value"] for a in nvd["descriptions"] if a["lang"] == "en"),
            "expat_cpe_matches": ranges,
        })
        for revision in [old_tag, parent, fix]:
            assert version_header(git("show", revision + ":expat/lib/expat.h")) == old_version
        assert version_header(git("show", fixed_tag + ":expat/lib/expat.h")) == fixed_version
        assert cve.encode() in git("show", fixed_tag + ":expat/Changes")
        assert git("merge-base", "--is-ancestor", fix, fixed_tag) == b""
        files = git("diff", "--name-only", parent, fix, "--", "expat/lib").decode().splitlines()
        rows.append({
            "cve": cve, "component": "libexpat", "primary_patch_function": function,
            "function_source": "expat/lib/xmlparse.c", "changed_library_files": files,
            "old_version": old_version, "old_tag": old_tag, "old_release_commit": commit(old_tag),
            "fix_parent": parent, "fix_commit": fix, "first_fixed_version": fixed_version,
            "fixed_tag": fixed_tag, "fixed_release_commit": commit(fixed_tag),
            "nvd": "https://nvd.nist.gov/vuln/detail/" + cve, "upstream_fix": UPSTREAM + "/commit/" + fix,
            "release_notes": UPSTREAM + "/blob/" + commit(fixed_tag) + "/expat/Changes",
        })
    save_json(DATA / "cases.json", rows)


def gitiles_project(project):
    by_tag = GITILES + project + "/+/refs/tags/" + TAG
    header = json.loads(download(by_tag + "?format=JSON")[5:])
    sha = header["commit"]
    return {"project": project, "commit": sha, "tag_url": by_tag, "tree_url": GITILES + project + "/+/" + sha}


def fetch_file(record, source, destination):
    url = record["tree_url"] + "/" + source
    data = base64.b64decode(download(url + "?format=TEXT"), validate=True)
    destination.write_bytes(data)
    return {"path": source, "url": url, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def get_automotive_evidence():
    prebuilt = DATA / "aaos-vndk33-arm64"
    prebuilt.mkdir(exist_ok=True)
    source = DATA / "aaos-source"
    source.mkdir(exist_ok=True)
    manifest = gitiles_project("platform/manifest")
    external = gitiles_project("platform/external/expat")
    snapshot = gitiles_project("platform/prebuilts/vndk/v33")
    manifest["file"] = fetch_file(manifest, "default.xml", source / "manifest.xml")
    root = ET.parse(source / "manifest.xml").getroot()
    assert root.find("default").get("revision") == "refs/tags/" + TAG
    for project in [external, snapshot]:
        entry = root.find("./project[@name='" + project["project"] + "']")
        assert entry is not None and "revision" not in entry.attrib
    external["metadata"] = fetch_file(external, "METADATA", source / "METADATA")
    external["build_definition"] = fetch_file(external, "Android.bp", source / "Android.bp")
    external["declared_version"] = re.search(
        r'\bversion:\s*"([^"]+)"', (source / "METADATA").read_text(encoding="utf-8")
    ).group(1)
    assert external["declared_version"] == "R_2_5_0"
    snapshot["module"] = fetch_file(snapshot, "arm64/Android.bp", prebuilt / "Android.bp")
    snapshot["notice"] = fetch_file(snapshot, "common/NOTICE_FILES/libexpat.so.txt", prebuilt / "NOTICE.txt")
    snapshot["header"] = fetch_file(snapshot, "arm64/include/external/expat/lib/expat.h", prebuilt / "expat.h")
    snapshot["elf"] = fetch_file(
        snapshot, "arm64/arch-arm64-armv8-a/shared/vndk-core/libexpat.so", prebuilt / "libexpat.so",
    )
    binary = (prebuilt / "libexpat.so").read_bytes()
    assert binary[:6] == b"\x7fELF\x02\x01" and int.from_bytes(binary[18:20], "little") == 183
    assert snapshot["elf"]["sha256"] == "758e14742456492af7e9612f15fb6be5c1252931590ca8b0882fdefd5937601f"
    snapshot["elf"]["architecture"] = "AArch64, ELF64, little endian"
    snapshot["embedded_version"] = re.search(rb"expat_([0-9]+\.[0-9]+\.[0-9]+)\x00", binary).group(1).decode()
    snapshot["header_version"] = version_header((prebuilt / "expat.h").read_bytes())
    assert snapshot["embedded_version"] == snapshot["header_version"] == "2.4.6"
    assert snapshot["elf"]["path"].removeprefix("arm64/") in (prebuilt / "Android.bp").read_text(encoding="utf-8")
    save_json(DATA / "aaos-provenance.json", {
        "automotive_tag": TAG, "manifest": manifest, "contemporaneous_source_project": external,
        "compatibility_prebuilt_project": snapshot,
        "observation_unit": "One official VNDK-v33 prebuilt ELF in an AAOS-tagged AOSP manifest.",
        "provenance_limit": "The manifest identifies separate source and snapshot projects. It does not establish that external/expat at this tag built the v33 ELF, or that a particular vehicle image contains it.",
    })


def trace_snapshot_source():
    prebuilt = DATA / "aaos-vndk33-arm64"
    project = json.loads((DATA / "aaos-provenance.json").read_text(encoding="utf-8"))
    origin = "ed7ede134401f09ef2fef1b1edcf789f35fee730"
    snapshot = project["compatibility_prebuilt_project"]
    origin_url = GITILES + snapshot["project"] + "/+/" + origin
    origin_message = json.loads(download(origin_url + "?format=JSON")[5:])["message"]
    assert "build 10954093" in origin_message and "android13-gsi" in origin_message
    original_elf_url = origin_url + "/" + snapshot["elf"]["path"]
    original_elf = base64.b64decode(download(original_elf_url + "?format=TEXT"), validate=True)
    assert original_elf == (prebuilt / "libexpat.so").read_bytes()
    module_url = origin_url + "/arm64/configs/module_paths.txt"
    module_paths = base64.b64decode(download(module_url + "?format=TEXT"), validate=True)
    assert b"libexpat.so external/expat" in module_paths.splitlines()

    ci_base = "https://ci.android.com/builds/submitted/10954093/vndk/latest/raw/"
    build = json.loads(download(ci_base + "BUILD_INFO"))
    assert build["bid"] == "10954093" and build["branch"] == "aosp-android13-gsi"
    assert build["target"]["apiary_target"] == "vndk" and "android-vndk-arm64.zip" in build["target"]["dir_list"]
    manifest = download(ci_base + "manifest_10954093.xml")
    (prebuilt / "manifest_10954093.xml").write_bytes(manifest)
    expat = ET.fromstring(manifest).find("./project[@path='external/expat']")
    assert expat is not None
    revision = expat.get("revision")
    android_file = GITILES + expat.get("name") + "/+/" + revision + "/lib/xmlparse.c"
    xmlparse = base64.b64decode(download(android_file + "?format=TEXT"), validate=True)
    reference_tag = "R_2_4_6"
    assert xmlparse == git("show", reference_tag + ":expat/lib/xmlparse.c")
    case_results = []
    for cve, function, short_fix, _, _ in CASES:
        fix = commit(short_fix)
        ancestry = subprocess.run(["git", "--git-dir", str(REPO), "merge-base", "--is-ancestor", fix, reference_tag])
        if ancestry.returncode not in (0, 1):
            ancestry.check_returncode()
        row = {"cve": cve, "function": function, "upstream_fix_ancestor_of_2_4_6": ancestry.returncode == 0}
        if cve in {"CVE-2024-45490", "CVE-2024-50602"}:
            markers = {"CVE-2024-45490": b"len < 0", "CVE-2024-50602": b"case XML_INITIALIZED:"}
            marker = markers[cve]
            pattern = rb"^" + function.encode() + rb"\(XML_Parser parser,.*?^}"
            def function_bytes(file_content):
                return re.search(pattern, file_content, re.MULTILINE | re.DOTALL).group()
            assert marker not in function_bytes(xmlparse)
            assert marker not in function_bytes(git("show", fix + "^:expat/lib/xmlparse.c"))
            assert marker in function_bytes(git("show", fix + ":expat/lib/xmlparse.c"))
            row["pinned_source_target_guard"] = "absent"
            row["upstream_fix_target_guard"] = "present"
            row["target_guard"] = marker.decode()
            row["function_sha256"] = hashlib.sha256(function_bytes(xmlparse)).hexdigest()
        case_results.append(row)
    save_json(prebuilt / "build-source-trace.json", {
        "aaos_tag": TAG, "aaos_tagged_snapshot_tree": snapshot["commit"],
        "official_snapshot_import": origin_url, "import_message": origin_message.split("Bug:",1)[0].strip(),
        "original_import_elf_url": original_elf_url,
        "original_import_elf_identical_to_tagged_elf": True,
        "elf_sha256": hashlib.sha256(original_elf).hexdigest(),
        "module_map_url": module_url, "module_map_entry": "libexpat.so external/expat",
        "ci_target": "vndk", "ci_build": build["bid"], "ci_build_info": ci_base + "BUILD_INFO",
        "ci_branch": build["branch"], "ci_snapshot_archive_listed": "android-vndk-arm64.zip",
        "ci_manifest": ci_base + "manifest_10954093.xml", "ci_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "source_project": expat.get("name"), "source_revision": revision, "android_source_file": android_file,
        "source_reference_tag": reference_tag, "source_reference_commit": commit(reference_tag),
        "source_reference_file": UPSTREAM + "/blob/" + commit(reference_tag) + "/expat/lib/xmlparse.c",
        "entire_android_xmlparse_c_identical_to_upstream_reference": True,
        "identical_source_file_sha256": hashlib.sha256(xmlparse).hexdigest(), "case_checks": case_results,
        "scope": "Independent source-level reference labels from AOSP import history, module mapping and the named build's exact manifest. Runtime exploitability was not tested.",
        "archive_limit": "The build's original android-vndk-arm64.zip and multiple.intoto.jsonl returned HTTP 404 in this audit. The import ELF byte comparison is between two AOSP Git objects, not against the expired CI archive. No signed source-to-binary attestation was verified.",
    })


if __name__ == "__main__":
    get_automotive_evidence()
    get_cases()
    trace_snapshot_source()
