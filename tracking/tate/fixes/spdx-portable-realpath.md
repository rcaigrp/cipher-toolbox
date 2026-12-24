# `.github/scripts/check-spdx.sh`: do not require GNU `realpath`

- **Answers:** issue #528 (`ci: clarify or remove check-spdx's GNU realpath
  dependency`). Related: #646 (resolve SPDX include paths on macOS) and #577.
- **Patch:** `fixes/spdx-portable-realpath.patch`
- **Branch in my clone:** `tate/spdx-portable-realpath` (based on `5e972709d`)

## What it fixes

`check-spdx.sh` walked the headers a BPF object includes with

```sh
cand=$(realpath --relative-to=. "$dir/$inc")
```

`realpath --relative-to` is a GNU extension, and `realpath` is not in
`base` POSIX or in the other scripts of `.github/scripts/` (25 `awk` calls,
no other external path tool). On a machine without it the check dies before
it checks anything:

```
$ PATH=/tmp/nopatch/bin .github/scripts/check-spdx.sh
.github/scripts/check-spdx.sh: 244: realpath: not found
exit=127
```

I made that reproducible here by putting symlinks to `/usr/bin`, `/bin` and
`/usr/local/bin` in a directory, deleting `realpath` from it, and running the
check with that directory as the whole `PATH` (awk, sed, grep, expr, find,
sort, uniq, mktemp, tr, xargs and git all still resolve there).

The patch replaces the call with a small POSIX shell function that spells out
what the SPDX rules actually want: the include's path relative to the checkout
root. It drops a leading `./` and any number of leading `../` from the
directory; a path that would leave the checkout keeps its `../`, which no
tracked path matches, so such a file is simply not queued (it could not be
listed in `$work/files` anyway, since that list is made from tracked paths).

## How I tested it

All on main `5e972709d`, in my clone of the repo:

| run | before patch | after patch |
|---|---|---|
| `.github/scripts/check-spdx.sh`, normal PATH | exit 0, `SPDX: 1632 files checked` | exit 0, byte-identical output |
| same, `realpath` removed from PATH | exit 127, `realpath: not found` | exit 0, byte-identical output to the unpatched run |

`shellcheck -S error` (the severity `lint.yml` uses) is clean before and
after.

`code/check-spdx-no-realpath.sh` is the harness for the table above; run it
in the repo. On the unpatched tree it prints

```
with-path              exit=0 (expected 0)
without-realpath       exit=127 (EXPECTED 0)
```

and on the patched tree `exit=0` both ways with `output identical`.

**Not verified:** whether the include-walk branch is exercised on this
checkout. No tracked `*.bpf.c` includes a header that resolves out of the
tree — the quoted includes I found are `vmlinux.h` (generated), and
`decoder.h`, `policy.h`, `serializer.h`, `xattr.h` under `bpf/lib/`, all of
which are tracked files and resolve to `bpf/lib/...` either way. So my test
shows the script no longer needs `realpath` and behaves identically on this
tree; it does not show that a hypothetical out-of-tree include is handled
better or worse than GNU `realpath` handled it. A test that adds a header
outside the checkout, or a fake `realpath` that fails, would close that gap —
there is no unit-test harness for these scripts in the repo today, which is
itself worth a note.