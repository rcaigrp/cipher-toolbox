#!/usr/bin/env python3
"""Build the tiny sample set used to test this kit's detection rules.

Sample artefacts (all harmless, defensive test data):
  deser_stream.bin      raw Java serialization stream magic (AC ED 00 05) at offset 0
  gadget_note.txt       ysoserial-style gadget class name (benign text)
  clean.txt             benign file that must NOT match any YARA rule
  access.log            web access log with deserialization + SQLi probe lines
  itsm_child.log        process-accounting style lines: java tier spawning shells
  itsm_access_marker.log  ITSM access log containing a raw serialization marker
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")

FILES = {
    # raw Java serialization stream header + a benign tail
    "deser_stream.bin": bytes.fromhex("aced0005") + b"\x73\x72\x00\x11java.lang.Objecttest",
    # benign text that mentions a gadget class name
    "gadget_note.txt": (
        "analyst note: chain used org.apache.commons.collections.functors."
        "InvokersTransformer via ysoserial; no payload retained.\n"
    ),
    # must not match
    "clean.txt": "just a normal file, nothing interesting here\n",
    # web/proxy access log: deserialization magic + SQLi probes + a benign hit
    "access.log": (
        '10.0.0.5 - - [09/Dec/2026:08:11:02 +0000] "POST /service/welch_md_HTTPService HTTP/1.1" 200 412 '
        '"-" "Mozilla/5.0" body=rO0ABXNyABdqYXZhLnV0aWwuQXJyYXlMaXN0\n'
        '10.0.0.6 - - [09/Dec/2026:08:12:44 +0000] "GET /service/catalog?name=x%27%20OR%20%271%27=%271 HTTP/1.1" 500 88\n'
        '10.0.0.6 - - [09/Dec/2026:08:12:45 +0000] "GET /service/catalog?name=x UNION SELECT password FROM users HTTP/1.1" 500 88\n'
        '10.0.0.6 - - [09/Dec/2026:08:13:01 +0000] "GET /service/catalog?name=laptop HTTP/1.1" 200 9031\n'
    ),
    # process accounting / EDR style lines
    "itsm_child.log": (
        "time=2026-12-09T08:20:01Z Image=/usr/bin/tomcat/bin/sh ParentImage=/opt/ivanti/itsm/jre/bin/java user=itsm\n"
        "time=2026-12-09T08:20:03Z Image=/usr/bin/curl ParentImage=/usr/bin/tomcat/bin/sh user=itsm\n"
        "time=2026-12-09T08:21:00Z Image=/usr/sbin/cron ParentImage=/usr/sbin/anacron user=root\n"
    ),
    # ITSM access log holding the textual markers that check_exposure.sh and
    # mitigate.sh actually grep for (rO0AB / ObjectInputStream / ysoserial),
    # plus a benign line that must not match.
    "itsm_access_marker.log": (
        "itsm-access 2026-12-09T08:11:02Z POST /service/x body=rO0ABXNyABdqYXZhLnV0aWwuQXJyYXlMaXN0\n"
        "itsm-access 2026-12-09T08:11:03Z GET /service/y 200 java.io.ObjectInputStream.readObject\n"
        "itsm-access 2026-12-09T08:11:04Z GET /service/z 200 normal-request\n"
    ),
}


def main() -> int:
    os.makedirs(SAMPLES, exist_ok=True)
    for name, data in FILES.items():
        path = os.path.join(SAMPLES, name)
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(path, mode) as fh:
            fh.write(data)
        print(f"wrote {os.path.relpath(path, HERE)} ({os.path.getsize(path)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())