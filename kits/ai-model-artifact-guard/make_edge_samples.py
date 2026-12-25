#!/usr/bin/env python3
"""Build the edge-case fixtures used by the regression tests. All synthetic and
harmless: corrupt/truncated containers and odd archive member names. Nothing
here is exploit code — just broken bytes and awkward filenames."""
import gzip
import os
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
EDGE = os.path.join(HERE, "edge")
os.makedirs(EDGE, exist_ok=True)


def write(name: str, data: bytes) -> str:
    p = os.path.join(EDGE, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


def build() -> list:
    """Create the edge fixtures and return the list of paths made."""
    made = []

    # A zip with its central directory chopped off: PK magic, but unparseable.
    good = os.path.join(EDGE, "_good.zip")
    with open(good, "wb") as f:
        with zipfile.ZipFile(f, "w") as z:
            z.writestr("a.txt", "hello")
    blob = open(good, "rb").read()
    made.append(write("trunc.zip", blob[: max(1, len(blob) - 20)]))
    os.remove(good)

    # A gzip whose compressed body is truncated mid-stream.
    made.append(write("trunc.gz", gzip.compress(b"hello world " * 10)[:25]))

    # A valid but empty archive.
    with open(os.path.join(EDGE, "empty.zip"), "wb") as f:
        zipfile.ZipFile(f, "w").close()
    made.append(os.path.join(EDGE, "empty.zip"))

    # An archive member whose name escapes the extraction directory (zip-slip).
    # The contents are inert text; only the NAME is the signal.
    with open(os.path.join(EDGE, "slip.zip"), "wb") as f:
        with zipfile.ZipFile(f, "w") as z:
            z.writestr("../../etc/cron.d/evil", "inert placeholder text\n")
    made.append(os.path.join(EDGE, "slip.zip"))

    return made


if __name__ == "__main__":
    for p in build():
        print("wrote", p)