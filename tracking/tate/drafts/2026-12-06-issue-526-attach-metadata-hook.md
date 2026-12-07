# Issue #526: signed attach metadata names no hook for fentry, fexit, lsm, tp_btf, fmod_ret

Draft analysis for Ryan to act on (not a fix).

## Root cause
`attach_kind_from_section()` in `tools/shirudo-build/package.c` (~line 734):
- `fmod_ret/<symbol>` and `fmod_ret.s/<symbol>` return `UPATCH_ATTACH_FMOD_RET` but never set `*target`, so the signed metadata records the kind with a null target.
- `fentry/`, `fexit/` (incl. `.s` variants), `lsm/` (incl. `.s`), `tp_btf/` fall through to the default `UPATCH_ATTACH_RAW_TRACEPOINT` with `*target = NULL`. These sections are accepted by `default_attach_section()` (the only thing letting them past the EOPNOTSUPP check), so a signed upatch can carry a kind/target combination that names no kernel hook.

Result: `{"kind": "raw_tracepoint", "target": null}` for an `fentry/do_nanosleep` program, and an empty target for fmod_ret.

## Fix sketch (needs maintainer sign-off on the format)
1. Decide the metadata shape: either add FENTRY/FEXIT/LSM/TP_BTF enum values + a target string, or (closer to current style) reuse the RAW_TRACEPOINT kind but set `*target` to the symbol/hook name. Note the signed loader and readers must agree on the meaning of a null target.
2. For all default-attach sections, set `*target = sec + prefix_len` (skipping a leading `?` handled by the caller), consistent with kprobe/xdp/uprobe handling.
3. Add the fmod_ret target too.
4. Add a test: build the fixture (`testing/fixtures/basic.bpf.c` with SEC("fentry/do_nanosleep")) and assert the serialized metadata names the hook.

## Why it matters
The signature is meant to lock the attach site; a signed upatch that reads back as "raw tracepoint, no target" is exactly the gap the metadata exists to close.

Status: analysis only, not fixed.
