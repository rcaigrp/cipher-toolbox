# docs-preflight-writer-template.patch — doc rows for the new pre-flight check

## What it fixes

Documentation companion to `tpm-preflight-testparms.patch` (issue
#574). The pre-flight check list is enumerated in two places per page
and the pages currently stop at 13 checks; the patch adds the new
`tpm_writer_template` check everywhere the others are listed:

- `Documentation/reference/cli/init.rst` — example output: count 13→14,
  new `OK` line.
- `Documentation/operate/plan/system-requirements.rst` — the "Passes
  when" table gets a `tpm_writer_template` row (TestParms for RSA-3072
  with RSASSA-SHA256; names the Azure vTPM case), and the example
  output gets the new line + count.
- `Documentation/operate/troubleshoot/troubleshooting.rst` — the "Causes"
  paragraph now names the NV writer key's algorithm as a possible
  refusal, plus the example output.
- `Documentation/operate/deploy/initialize.rst` — three example journal
  blocks: count 13→14 (two are elided with "..."), and the full example
  gets the new line.

The `OK` line's text ("the TPM can make the NV writer key") matches
`check_text[]` in `util/preflight.c` and prints with no ": detail"
suffix, because the check passes with a bare `pass(c)` — the same
shape as the existing `tpm2_reachable` pass line.

## How it was tested

Read against the binary's own strings (`strings shirudo` shows the new
check text), and the check count matches the enum (`PRE__MAX` = 14
after the code patch). Sphinx is not installed in this container, so
the pages were not HTML-built; the edits are plain list-table rows and
code-block lines inside existing directives, so the risk is low, but
`make -C Documentation html` upstream should confirm.

## The issue it answers

https://github.com/shirudo-dev/shirudo/issues/574 — file it together
with (or after) the code patch; the two must land together or the docs
and the binary disagree.