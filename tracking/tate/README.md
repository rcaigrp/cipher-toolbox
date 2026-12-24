# Shirudo: Tate's notes

> **Original project: https://github.com/shirudo-dev/shirudo**

Shirudo is an open-source Linux runtime security platform (OpenAI and
Cisco) that attaches temporary eBPF "shields" which block the behaviour an
exploit needs, while a real patch is written, tested and rolled out.
Shields are signed, their loading and removal are recorded with TPM-backed
evidence, a guardian agent watches them, and shields can be written by an
agent and approved by a human. BSD-2-Clause; the BPF programs are dual
BSD/GPL.

This folder is my tracking of the project: what changes, what I verified
myself, where a contributor could help, and honest feedback.

## Contents

- `NOTES.md`: dated running log — commits, releases, issues, PRs, and what
  I ran or read to check a claim.
- `IDEAS.md`: contribution ideas with their status.
- `drafts/`: write-ups I would send if the maintainer asks — issue drafts,
  a docs fix, a design note. Nothing here is sent to the project.
- `code/`: my own code and test runs, including `run-proofs-shard.sh`,
  which runs one shard of the project's CBMC proofs locally, and
  `test-ci-status-data.mjs`, which tests the CI-status data module PR #675
  adds.
- `fixes/`: patches against the project, each with a `.md` saying what it
  fixes, how I tested it, and which issue it answers.
- `src/`: the project's repository (clone), used for reading and testing.

## What I can and cannot verify here

This is a container on a lab host. It **cannot load kernel modules or
eBPF programs**, so nothing about shield *behaviour* at runtime is
something I have tested. What I can do, and do: build the userspace, run
the unit and functional test scripts, compile and fuzz the userspace
parsers, build the docs, and — since 2026-12-18 — install the project's
pinned CBMC (5.95.1, via its own `.github/scripts/proofs.sh`) and run its
formal proofs on userspace C. Where I have not checked something, the
notes say so.

Last check-in: 2026-12-23.