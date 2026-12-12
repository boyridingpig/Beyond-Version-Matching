"""Reconcile the historical slide and verify the provenance of four fixed zlib snapshots."""
import argparse
import base64
import csv
import hashlib
import json
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
AOSP = "https://android.googlesource.com/platform/external/zlib"
CHROMIUM = "https://chromium.googlesource.com/chromium/src/third_party/zlib"
UPSTREAM = "https://github.com/madler/zlib"
UP_FIX = "5c44459c3b28a9bd3283aaceab7c615f8020c531"
CH_FIX = "28ea0a999dd913e904c076df93f2da6158ee4c2b"
ANDROID = {
    "android-12.0.0_r1": ("df6ac402249e92a197ec606e1f1aac246e89e4b4", "eb9ce8c993117f27ea0e5bccc0f2fee2a5323066"),
    "android-13.0.0_r1": ("f5ce96f26d2db8f4f3e64ce9ec231c19c7ee1041", "cb89dc607cd4b85d98867f14216c3370109be64d"),
}
UPSTREAM_TAGS = {
    "v1.2.11": "cacf7f1d4e3d44d871b605da3b647f07d718623f",
    "v1.2.12": "21767c654d31d2dccdde4330529775c6c5fd5389",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def get(url):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=40) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in (429,500,502,503,504) or attempt==3:
                raise
            time.sleep(2**attempt)


def source_bytes(project, commit, filename):
    return base64.b64decode(get(f"{project}/+/{commit}/{filename}?format=TEXT"))


def version(header):
    return re.search(rb'^#define ZLIB_VERSION\s+"([^"]+)"', header, re.MULTILINE)[1].decode()


def write_json(name, obj):
    (HERE/name).write_text(json.dumps(obj, indent=2, ensure_ascii=False)+"\n",encoding="utf-8")


def write_csv(name, rows):
    with (HERE/name).open("w", newline="", encoding="utf-8") as output:
        w = csv.DictWriter(output,fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def extract_table(deck):
    slide = "ppt/slides/slide8.xml"
    ns = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
    with zipfile.ZipFile(deck) as z:
        raw = z.read(slide)
    tables = ET.fromstring(raw).findall(".//a:tbl", ns)
    if len(tables)!=1:
        raise ValueError("Expected the single zlib evaluation table from page 8")
    cells = [["".join(t.text or "" for t in cell.findall(".//a:t", ns))
              for cell in row.findall("a:tc",ns)] for row in tables[0].findall("a:tr",ns)]
    if cells[0] != ["Test files","Files","Decided","Not enough evidence"]:
        raise ValueError(cells[0])
    return dict(deck_name=deck.name,deck_sha256=digest(deck.read_bytes()),slide=slide,
                slide_xml_sha256=digest(raw),headers=cells[0],body=cells[1:])


def reconcile(table):
    data = []
    for name,total,decided,unknown in table["body"]:
        if name == "Total":
            continue
        data.append(dict(group=name,role="reference" if name.startswith("Reference builds") else "other",
                         files=int(total),decided=int(decided),inconclusive=int(unknown),
                         provenance="midterm slide 8 group totals"))
    if any(r["files"]!=r["decided"]+r["inconclusive"] for r in data):
        raise ValueError("Slide denominators do not balance")
    write_csv("midterm_groups.csv",data)
    summary = []
    for name,rows in (("all files",data),("reference files",[x for x in data if x["role"]=="reference"]),
                      ("other files",[x for x in data if x["role"]=="other"])):
        total = sum(x["files"] for x in rows)
        decided = sum(x["decided"] for x in rows)
        summary.append(dict(population=name,files=total,decided=decided,inconclusive=total-decided,
                            coverage_pct=round(100*decided/total,2),
                            evidence="arithmetic from archived group totals"))
    if [int(x) for x in table["body"][-1][1:]] != [summary[0][k] for k in ("files","decided","inconclusive")]:
        raise ValueError("Total row does not match the individual groups")
    write_csv("midterm_denominators.csv",summary)


def git(repo, *args):
    return subprocess.check_output(["git","-C",str(repo),*args],encoding="utf-8").strip()


def contains(repo,ancestor,child):
    rc = subprocess.run(["git","-C",str(repo),"merge-base","--is-ancestor",ancestor,child]).returncode
    if rc not in (0,1):
        raise ValueError("Could not determine ancestry")
    return rc==0


def source_audit(repo):
    chromium_repo=repo/"chromium-history"
    chromium_repo.mkdir()
    git(chromium_repo,"init","--quiet","--bare")
    git(repo,"init","--quiet","--bare")
    git(repo,"fetch","--quiet","--filter=blob:none","--no-tags",UPSTREAM+".git",
        *(f"refs/tags/{tag}:refs/tags/{tag}" for tag in UPSTREAM_TAGS),UP_FIX)
    git(chromium_repo,"remote","add","chromium",CHROMIUM)
    git(chromium_repo,"config","remote.chromium.promisor","true")
    git(chromium_repo,"config","remote.chromium.partialclonefilter","blob:none")
    git(chromium_repo,"fetch","--quiet","--filter=blob:none","--no-tags","chromium",*[c for _,c in ANDROID.values()])
    fields = git(repo,"diff","--name-only",UP_FIX+"^",UP_FIX).splitlines()
    if set(fields)!={"deflate.c","deflate.h","trees.c"}:
        raise ValueError("Unexpected upstream patch file list")
    message=git(chromium_repo,"log","-1","--format=%B",CH_FIX)
    if UPSTREAM+"/commit/"+UP_FIX not in message:
        raise ValueError("Expected explicit upstream link in the Chromium import")
    advisory_url="https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2018-25032"
    advisory=json.loads(get(advisory_url))["vulnerabilities"][0]["cve"]
    matches=[m for c in advisory["configurations"] for n in c["nodes"] for m in n.get("cpeMatch",[])
             if m["vulnerable"] and m["criteria"]=="cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*"]
    if advisory["id"]!="CVE-2018-25032" or len(matches)!=1 or matches[0].get("versionEndExcluding")!="1.2.12":
        raise ValueError("NVD range changed; review before updating the evidence")
    write_json("nvd_range.json",dict(cve=advisory["id"],nvd_modified=advisory["lastModified"],
                                    source=advisory_url,matched_cpe=matches[0]))
    rows=[]
    equality=[]
    for tag,commit in UPSTREAM_TAGS.items():
        if git(repo,"rev-parse",tag+"^{commit}")!=commit:
            raise ValueError("Moved upstream tag "+tag)
        raw_url=f"https://raw.githubusercontent.com/madler/zlib/{commit}/zlib.h"
        header=get(raw_url)
        presence=contains(repo,UP_FIX,commit)
        if (tag=="v1.2.12")!=presence or version(header)!=tag[1:]:
            raise ValueError("Unexpected source version or ancestry")
        rows.append(dict(target=tag,source_commit=commit,header_version=version(header),
                         source_evidence="upstream release ancestry",fix_on_source_lineage=presence,
                         chromium_revision="",header_sha256=digest(header),
                         source_link=f"{UPSTREAM}/tree/{commit}",metadata_link="",fix_link=f"{UPSTREAM}/commit/{UP_FIX}"))
    for tag,(android,chrome) in ANDROID.items():
        tag_url=f"{AOSP}/+/refs/tags/{tag}"
        current=json.loads(get(tag_url+"?format=JSON")[4:])
        if current["commit"] != android:
            raise ValueError("Moved Android tag "+tag)
        meta=source_bytes(AOSP,android,"METADATA").decode()
        meta_rev=re.search(r'version:\s*"([0-9a-f]+)"',meta)[1]
        if meta_rev!=chrome or not contains(chromium_repo,CH_FIX,chrome):
            raise ValueError("Chromium release pin/backport ancestry mismatch")
        header=source_bytes(AOSP,android,"zlib.h")
        if version(header)!="1.2.11":
            raise ValueError("Unexpected Android ZLIB_VERSION")
        persisted=git(chromium_repo,"rev-parse",chrome+":trees.c")==git(chromium_repo,"rev-parse",CH_FIX+":trees.c")
        if not persisted:
            raise ValueError("trees.c changed after the Chromium patch; inspect manually")
        for name in fields:
            a=source_bytes(AOSP,android,name)
            c=subprocess.check_output(["git","-C",str(chromium_repo),"cat-file","blob",chrome+":"+name])
            if a!=c:
                raise ValueError("Affected file differs between Chromium and Android: "+name)
            equality.append(dict(target=tag,file=name,aosp_sha256=digest(a),chromium_sha256=digest(c),
                                 equal_bytes=True,bytes=len(a),aosp_link=f"{AOSP}/+/{android}/{name}",
                                 chromium_link=f"{CHROMIUM}/+/{chrome}/{name}"))
        rows.append(dict(target=tag,source_commit=android,header_version=version(header),
                         source_evidence="explicit Chromium backport, ancestry, three complete files identical",
                         fix_on_source_lineage=True,chromium_revision=chrome,header_sha256=digest(header),
                         source_link=tag_url,metadata_link=f"{AOSP}/+/{android}/METADATA",fix_link=f"{CHROMIUM}/+/{CH_FIX}"))
    for name in fields:
        if len({r["aosp_sha256"] for r in equality if r["file"]==name})!=1:
            raise ValueError("The two Android tags do not share the same affected source file")
    write_csv("source_provenance.csv",rows)
    write_csv("source_file_checks.csv",equality)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deck",type=Path,help="Optional original midterm PowerPoint to re-extract slide 8.")
    parser.add_argument("--slide-only",action="store_true",help="Recompute the historical counts offline.")
    args=parser.parse_args()
    if args.deck:
        write_json("slide8_table.json",extract_table(args.deck))
    reconcile(json.loads((HERE/"slide8_table.json").read_text(encoding="utf-8")))
    if not args.slide_only:
        with tempfile.TemporaryDirectory(prefix="aaos-zlib-check-") as cache:
            source_audit(Path(cache))
    print("Zlib audit complete.")
