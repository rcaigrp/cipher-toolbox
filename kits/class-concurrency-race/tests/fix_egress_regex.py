#!/usr/bin/env python3
"""Fix detections/race-class-egress.yaml: widen the temp/cache artefact regex.

Problem (found by tests/test_detections.py): the pattern required a literal
"tmp|temp|cache|.tmp|~" DIRECTORY component followed by one name segment and a
known extension, so realistic names never matched:
    /d/app_1.zip.part          (download in progress)
    /f/pkg.1.2.3-1.crdownload  (Chrome's own download artefact)
    /x/tmpdir.abc.lock         (lock file)
    /z/installer.exe.part
    /t/out.lock
    /u/.tmp/report.docx

Fix: keep the same idea and the same alert-only, low-level character, but match
either (a) a temp/cache DIRECTORY component followed by a known artefact
extension anywhere later in the path, or (b) a known artefact extension at the
END of the segment. Verified against benign URLs in the test for no new noise.
"""
import re
import sys

PATH = "detections/race-class-egress.yaml"

OLD = r"(?i)(^|[/?&=])(tmp|temp|cache|\.tmp|~)[/.][A-Za-z0-9_.\-]{1,24}\.(tmp|lock|part|crdownload|zip|jar|tar|gz|sh|dll|exe)([?&]|$)"

# (a) a tmp/temp/cache dir component, then a known artefact extension later
#     (b) a segment whose filename ends in a known artefact extension
NEW = (r"(?i)(?:^|[/?&=])(?:[a-z0-9_.\-]*(?:tmp|temp|cache)[a-z0-9_.\-]*)"
       r"(?:[/?&=])(?=[^?&]*\.(?:tmp|lock|part|crdownload|zip|jar|tar|gz|sh|dll|exe)(?:[?&]|$))"
       r"|(?:^|[/?&=])[a-z0-9_.\-]*\.(?:tmp|lock|part|crdownload|zip|jar|tar|gz|sh|dll|exe)(?:[?&]|$)")

MUST_FIRE = [
    "/d/app_1.zip.part",
    "/f/pkg.104.2.1.1306-1.crdownload",
    "/x/tmpdir.abc.lock",
    "/u/.tmp/report.docx",
    "/t/out.lock",
    "/z/installer.exe.part",
    "/v/tmp/app_cache.a.tmp",
    "/dl/tmp/cache.1234.tmp",
    "/y/temp/tmp2z9x8s.jar",
    "/w/cache/app-1.0.tar.gz",
    "/k/download/setup.sh",
]
MUST_STAY_QUIET = [
    "/index.html",
    "/assets/style.css",
    "/about",
    "/api/v1/users",
    "/tmpdir/page.html",
    "/images/logo.png",
    "/news/2026/12/story?id=7",
    "/search?q=cache",
    "/files/report.pdf",
]


def main():
    s = open(PATH, encoding="utf-8").read()
    if OLD not in s:
        print("ERROR: old regex not found verbatim; refusing to guess.")
        return 1
    s = s.replace(OLD, NEW)
    open(PATH, "w", encoding="utf-8").write(s)

    # Verify the regex we just wrote actually behaves, by re-reading the file.
    import yaml
    d = yaml.safe_load(open(PATH, encoding="utf-8"))
    rx = re.compile(d["detection"]["selection"]["cs-uri-query|re"])
    bad = 0
    for u in MUST_FIRE:
        if not rx.search(u):
            print(f"  STILL MISSING {u}")
            bad += 1
    for u in MUST_STAY_QUIET:
        if rx.search(u):
            print(f"  NEW FALSE POSITIVE {u}")
            bad += 1
    print(f"regex rewrite: {len(MUST_FIRE)} must-fire, {len(MUST_STAY_QUIET)} must-stay-quiet, {bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())