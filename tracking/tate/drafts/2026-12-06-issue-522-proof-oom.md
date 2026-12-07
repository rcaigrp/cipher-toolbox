# Issue #522: upatch-writer proofs OOM since f517e021

Draft analysis (not fixed).

Evidence: nightly Proofs runs at f852db1 (runs 47510340829, 47637681804) report `FAILED upatch-writer-kprobes (-DLEN=14): out of memory at 6 GB` and `FAILED upatch-writer-uprobes (-DLEN=0)`. f517e02 changed uprobe binary reading to `--uprobe-file`/`--sysroot`.

First step: read the proofs at `tools/shirudo-build/proofs/` (or wherever the upatch-writer proofs live), diff f517e02's proof files, see how the new uprobe path widens the proof's memory. Likely culprit: a larger/longer path in the model, or a new branch with bigger unwind.

Second step: try with `-DLIMIT`/`--unwind` tuned down or split the proof, or add a smaller LEN case. Ryan/maintainer may need to rerun with more RAM or restructure the harnesses.

Status: analysis only.
