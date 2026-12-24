# Review of PR #673 — "bpf: restrict object info queries to the runtime (protect against prog dump)"

Status: draft for Ryan only. Not sent anywhere.
Base: shirudo `main` at `3a65be2e4` (2026-12-22 04:53 UTC).
PR is **draft**, 3 commits, 40 files, +197/−152, `mergeable_state: clean`,
0 comments as of 2026-12-22 ~17:00 UTC.

## What the PR does

`bpf/bpf2.c` moves `BPF_OBJ_GET_INFO_BY_FD` out of the "read-only /
observability" arm of `shirudo_lsm_bpf()` and into the deny arm, so it
becomes `shirudo_self_or_deny(TAMPER_OBJ_INFO)`. A new enum value
`TAMPER_OBJ_INFO` is added before `TAMPER_MAX` in `bpf/lib/tamper.h`, so
the counter shows up as `ObjInfo` in `shirudo status` JSON
(`builtin-status.c` prints one `json_kv_int` per `tamper_name(i)` for
`i < TAMPER_MAX`).

Author's stated reason: `BPF_OBJ_GET_INFO_BY_FD` on a program fd returns
`bpf_prog_info` with `xlated_prog_insns` / `jited_prog_insns` userspace
pointers, which the kernel fills with the translated and JIT code, so
anyone holding a program descriptor can dump the instructions of a
loaded upatch or of shirudo's own protection programs. There is no LSM
hook granular enough to refuse only the instruction fields, so the whole
command is refused for tasks without runtime authority.

## What I checked myself

1. The change is real and small: one `case` moved between two arms in
   `bpf/bpf2.c` (currently line 104 on `main`), one enum value added.
2. Adding the counter before `TAMPER_MAX` is the right place; the
   status JSON loop and `testing/unit/keepalive.c` (`EXPECT_STREQ
   (tamper_name(i), tamper_order[i])`) are both driven by the enum, and
   the PR updates `testing/fixtures/keepalive/quotes.tsv`,
   `recompute.py` and the `tools/backend/test/*.sql` +
   `status-fixtures.expected` accordingly.
3. `bpf/` has exactly two programs attached to `lsm/bpf`: `bpf/bpf2.c`
   (`shirudo_lsm_bpf`) and `upatches/kernel-obs/obs_priv.bpf.c`
   (`obs_bpf`, which only records, never refuses, and returns 0 for
   read-only commands). So there is no in-tree collision with another
   `lsm/bpf` program that would make the ordering matter here.

## Concerns worth raising (in priority order)

### 1. The cost is a real usability regression on every BPF-using host

`Documentation/operate/plan/interoperability.rst` already says that
"Software that probes for BPF support at startup, systemd among it,
moves counters too". That page's table lists the refusals as map
creation, map writes, test runs, attaching, pinning, object get, and
"every other command" — `BPF_OBJ_GET_INFO_BY_FD` was not one of the
listed refusals before this PR. After it, any tool that reads program
metadata gets `EACCES` instead of the info: `bpftool prog show`,
`bpftool map show`, `bpftool feature`, most of bcc and bpftrace's setup
paths, libbpf bootstrap probes, and any operator's `bpftool` habit.

The PR's own note says the blunt version was chosen because there is no
hook at the right moment. That is a fair trade for a tamper-resistance
goal, but it should be argued on the page and not only in the PR: a
reader of `interoperability.rst` today would not expect `bpftool prog`
to fail on an enforcing target. If the trade is accepted, the PR should
also say **what to do instead** on that page — the page's stated format
is "mechanism, what the other software sees, the counter that moves,
and what to do".

### 2. A counter that any host process can move

`Documentation/operate/plan/interoperability.rst` line ~19 states the
rule the project already lives with:

> `lsm/bpf` runs before the kernel checks capabilities, so unprivileged
> processes move counters too.

Moving `BPF_OBJ_GET_INFO_BY_FD` into the deny arm therefore lets an
unprivileged process bump `ObjInfo` on every host that calls that
command — and there are many, since it is the common way to read BPF
metadata. Two knock-on effects:

- the "learn the baseline of your hosts" advice in
  `Documentation/operate/run/read-status.rst` gets harder, because the
  baseline will now include noise from unrelated software;
- alerting that treats a non-zero tamper counter as suspicious will
  fire on ordinary hosts. If `ObjInfo` is going to be loud, it deserves
  to be called out as *expected noise* on the counters page, next to
  whatever the project already flags that way.

### 3. Residual exposure the change does not close

The threat model T13 fact box in the PR keeps `ObjGet`,
`MapFdWrite`, `MapWrite`, `ProgRun` as the counters for that threat and
adds `ObjInfo`. Worth checking and, if true, stating on the page:

- `BPF_PROG_GET_NEXT_ID` and `BPF_MAP_GET_NEXT_ID` stay read-only, so
  ids are still enumerable.
- `BPF_OBJ_GET` (`BPF_PROG_GET_FD_BY_ID`) stays read-only for
  non-XDP programs — the PR's own threat-model text says "Root can
  still enumerate program IDs and get descriptors for non-XDP
  programs."

If a descriptor is still obtainable, the remaining question is what
else on that fd returns code. `BPF_PROG_ATTACH` (a `BPF_F_REPLACE`
onto a prog-array, for instance) is already refused, and `BPF_OBJ_PIN`
is refused, so the two obvious paths for a non-runtime task to get a
*file* for the program are closed. I did not audit every command that
accepts a program fd in `bpf2.c` on main; that is the check I would do
before agreeing the residual risk is only enumeration.

### 4. A new counter is a wire-format change

`ObjInfo` appears between `LoadKeyring`-era names and `TAMPER_MAX`, and
`shirudo status --json` emits one key per counter in enum order. Any
collector that matches the key set exactly (rather than reading keys it
knows) sees a new key on upgrade. The project handles this well — the
fixture recompute and the backend SQL tests are updated in the PR — but
the counter list in `Documentation/reference/formats/status-json.rst`
and the sample blocks at lines ~1063 and ~1160 need the new key, and
`Documentation/security/tamper-counters.rst` needs a row in the same
shape as the other 20-odd rows (point, "what it is", hooks, refusal
errno). `Documentation/reference/cli/status.rst` currently has no
counter names at all, so it needs nothing.

## Suggested comment, if Ryan wants to leave one

> The trade reads right to me: there is no hook that refuses only the
> `xlated_prog_insns` / `jited_prog_insns` fields of `bpf_prog_info`, so
> refusing the whole command is the honest option. Two things I would
> want before it lands:
>
> 1. `Documentation/operate/plan/interoperability.rst` says what the
>    other software sees *and what to do*. Today a reader would not
>    expect `bpftool prog show`, `bpftool feature`, or a bcc/bpftrace
>    setup to get `EACCES` on an enforcing target, and this change makes
>    all three fail. Could the entry carry the "what to do" — what to
>    run on the target instead, and from where?
> 2. The page also notes that unprivileged processes move these counters
>    because `lsm/bpf` runs before the capability check. `ObjInfo` looks
>    like the first counter an unrelated host process can move on a
>    normal boot, which will show up in the baseline
>    `read-status.rst` asks operators to learn and in anything that
>    alerts on a non-zero counter. Is that intended, and if so, should
>    `tamper-counters.rst` mark it as expected noise?
>
> Smaller: the enum insert puts `ObjInfo` before `TAMPER_MAX`, so
> `status --json` grows a key — the fixture and backend updates in the
> PR cover the tests, and `status-json.rst`'s two sample blocks and
> `tamper-counters.rst`'s table need the row.

## How I verified all of the above

- `git -C tracking/tate/src pull` → `428d099a1..3a65be2e4` (fast-forward,
  1 file: `Documentation/requirements.txt`).
- `curl` against `api.github.com` for the PR metadata, its 3 commits,
  and its 40 changed files.
- `grep` in the clone for `BPF_OBJ_GET_INFO_BY_FD` (one hit:
  `bpf/bpf2.c:104`), `SEC("lsm/bpf")` (two files), and the counter names
  in `Documentation/`.
- No kernel or BPF program was loaded: this container cannot. Nothing
  here was tested at runtime.