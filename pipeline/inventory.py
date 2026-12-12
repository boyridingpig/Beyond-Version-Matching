"""Bind the blind targets to SBOMs and freeze the candidate set before binary inspection."""
import json

from evaluate import OUT, ROOT, bind_sbom, classify_metadata, inventory, ranges, resolve, rows, save, semver, write_rows


def main():
    (OUT/"sboms").mkdir(parents=True,exist_ok=True)
    limits = ranges()
    catalog = json.loads((ROOT/"evidence/metadata_catalog.json").read_text(encoding="utf-8"))
    inputs = rows(ROOT/"builds/targets.csv")
    provenance = json.loads((ROOT/"data/aaos-provenance.json").read_text(encoding="utf-8"))
    public = dict(sample_id="AAOS-VNDK33",path="data/aaos-vndk33-arm64/libexpat.so",
                  sha256=provenance["compatibility_prebuilt_project"]["elf"]["sha256"])
    tests = [(t,[t["cve"]],"controlled") for t in inputs] + [(public,sorted(limits),"public")]
    ledger, public_tasks = [], []
    for t,cves,scope in tests:
        path = resolve(t["path"])
        occurrence = path.relative_to(ROOT).as_posix()
        document = inventory(t["path"],t["sha256"],occurrence)
        sbom = OUT/"sboms"/(t["sample_id"]+".cdx.json")
        save(sbom,document)
        version,digest = bind_sbom(json.loads(sbom.read_text()),path,occurrence)
        for cve in cves:
            candidate = semver(version) < semver(limits[cve])
            status = classify_metadata(cve,digest,catalog)[0] if candidate else "NoAlert"
            ledger.append(dict(scope=scope,sample_id=t["sample_id"],cve=cve,declared_version=version,
                               end_exclusive=limits[cve],candidate=int(candidate),metadata=status,sha256=digest))
            if scope=="public" and candidate:
                public_tasks.append(dict(sample_id=t["sample_id"],cve=cve,sha256=digest,path=t["path"]))
    write_rows(OUT/"initial_screen.csv",ledger)
    write_rows(ROOT/"evidence/field_targets.csv",public_tasks)


if __name__=="__main__":
    main()
