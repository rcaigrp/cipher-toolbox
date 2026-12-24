# check-spdx: follow quoted include names that carry spaces

## What it fixes

`.github/scripts/check-spdx.sh` walks every header a BPF object pulls in
(so it can require the dual licence on all of it). It found the include
names with:

```sh
for inc in $(sed -n 's/^[[:space:]]*#[[:space:]]*include[[:space:]]*"\([^"]*\)".*/\1/p' "$f"); do
```

Word splitting on `$(...)` tears any quoted name containing a space
apart: `#include "shared types.h"` becomes two lookups, `shared` and
`types.h`. Neither matches the real file, so the header is never followed
into the BPF-object closure and its SPDX tag is never checked against
`GPL-2.0 OR BSD-2-Clause`. A header compiled into a BPF object could
therefore carry `BSD-2-Clause` alone, or nothing, and the check would
pass.

## The change

- `check-spdx.sh`: one include per loop iteration via
  `sed ... | while IFS= read -r inc; do ... done`. The inner loop only
  appends paths to `$work/bpf.next`, so the subshell of the pipeline
  loses nothing the script needs (no variable crosses the pipe).
- `t0002-check-spdx.sh`: a new case — `fx/quoted.bpf.c` includes
  `"shared types.h"`, a `BSD-2-Clause` header that is compiled into a
  BPF object and must be reported; plus a test that the exact report
  line appears, including the header name with its space. The expected
  problem count in the whole-tree test moves 21 → 22.

## How it was tested

On this machine (no kernel/BPF programs needed — this is pure shell):

- `sh testing/ci-checks/t0002-check-spdx.sh`: 11/11 ok, exit 0
  (before the fix, test 6 "a quoted include name keeps its spaces"
  fails).
- All 12 `testing/ci-checks/t0*.sh` scripts pass (exit 0); t0003/t0006/
  t0010 skip for missing prerequisites (checkpatch.pl, spatch, zstd).

## Which issue it answers

None — I found this while reading the check script and the new
quoted-include test I wrote; the upstream repo has no issue covering it.
The bug is in the licence gate that backs the project's dual-licence
rule for BPF objects, so it is security-adjacent, but low severity: it
only lets a mis-licensed header through the check.