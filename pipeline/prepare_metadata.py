"""Index public statements by their documented subject, before using any controlled labels."""
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return json.loads((ROOT/path).read_text(encoding="utf-8"))


def main():
    cases = read("data/cases.json")
    public = read("data/aaos-vndk33-arm64/build-source-trace.json")
    assertions = []
    for c in cases:
        assertions.append(dict(cve=c["cve"],subject_id="upstream-commit:"+c["fix_commit"],
                               patch_state="Patched",source=c["upstream_fix"]))
        assertions.append(dict(cve=c["cve"],subject_id="upstream-tag:"+c["fixed_tag"],
                               patch_state="Patched",source=c["release_notes"]))
    for cve in ("CVE-2022-23852","CVE-2022-23990"):
        for version in ("10","11","12","12L"):
            assertions.append(dict(cve=cve,subject_id="android-runtime-bulletin:2022-09:"+version,
                                   patch_state="Patched",source="https://source.android.com/docs/security/bulletin/2022-09-01"))
    public_subjects = ["android-build:vndk:"+public["ci_build"],"android-source-commit:"+public["source_revision"]]
    catalog = dict(assertions=assertions,artifact_subjects={public["elf_sha256"]:public_subjects},
                   subject_evidence=[public["official_snapshot_import"],public["module_map_url"],public["ci_manifest"]],
                   scope="The import, module map and manifest name the public snapshot's build and Android source revision. Upstream source content comparisons are reserved for an external source cross-check. The laboratory files carry no public build subject.")
    (ROOT/"evidence/metadata_catalog.json").write_text(json.dumps(catalog,indent=2)+"\n",encoding="utf-8")


if __name__ == "__main__":
    main()
