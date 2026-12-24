import sys

import yara

def main() -> int:
    if len(sys.argv) < 2:
        print("usage: check_yara.py FILE.yar [FILE.yar ...]", file=sys.stderr)
        return 2
    rc = 0
    for path in sys.argv[1:]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                src = f.read()
            rules = yara.compile(source=src)
            print(f"OK   {path} (compiled)")
        except Exception as e:  # yara raises yara.SyntaxError / Error
            rc = 1
            print(f"FAIL {path}: {e}")
    return rc

if __name__ == "__main__":
    sys.exit(main())
