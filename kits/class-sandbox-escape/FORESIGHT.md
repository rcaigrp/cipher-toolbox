# Class: sandbox-escape through the host-facing helper ("the boundary broker")

Scope of this note: the bug class where **the sandbox boundary is broken not by the kernel
the sandbox is defending, but by the privileged host-side component that serves the
sandbox's requests** — FUSE/virtio-fs daemons, 9p, vhost-user, device passthrough (CUSE),
inherited file descriptors, and runtime self-re-exec (`/proc/self/exe`). Triggered by the
gVisor chain reported 2026-12-08 and its direct sibling in Kata Containers.

## 1. Why this class, and why now

The material on this beat for 2026-12-09 is dominated by *browser* memory bugs (a batch of
Chromium use-after-free / type-confusion CVEs) and by *web* RCE (IIS/ASP.NET "NemesIIS").
Both are loud. The quieter and structurally more interesting item is the container one:

- Xint reported that a researcher ("Taisic Yun", via the Xint platform) chained **four**
  vulnerabilities in gVisor so that an ordinary attacker-controlled OCI image gets **read and
  write access to the host root block device and then UID-0 code execution on the host**, in
  **default configuration, with no special flags**
  (<https://xint.io/blog/4-vulnerabilities-that-enabled-a-gvisor-escape>, 2026-12-08).
- The Hacker News coverage (2026-12-09,
  <https://thehackernews.com/2026/12/researchers-chain-four-gvisor-flaws-to.html>) states the
  affected range is **`release-20261019.0` through `release-20261109.0`**, the last fix shipped
  the previous week, and that operators should move to **`release-20261130.0` or later**. It
  also states the researchers have reported **a way around one of the earlier fixes, still
  under review** as of 2026-12-08.
- **Only one of the four is a published CVE record I could verify**: CVE-2026-96812 (NVD,
  CVSS 8.8, HIGH, CWE-269/CWE-668) — "Improper Exposure of Resource to Wrong Sphere in the
  host file helper (gofer) … with CUSE enabled allows a local attacker with container image
  deployment privileges to achieve root code execution on the host. By including a `/dev/cuse`
  character device node in a container image, opening the device passes through to the host …
  to overwrite root udev helper memory." Fixed by gvisor commit `573a9e73cf844f`
  (<https://nvd.nist.gov/vuln/detail/CVE-2026-96812>).
  **Unknown:** NVD lists CVE-2026-96812 as *Awaiting Analysis* with no KEV entry and no known
  exploitation. The other three flaws in the chain have **no CVE id in anything I could see**;
  do not assume ids for them.

### The design pattern, stated precisely

Every strong sandbox is a *split* system: untrusted code runs in a constrained context, and a
privileged host process **services requests on its behalf**.

| Sandbox | Constrained side | Host-side broker (the thing that breaks) |
|---|---|---|
| gVisor | Sentry-sandboxed app | `runsc-gofer` (file service), `runsc-sandbox`, device passthrough |
| Kata Containers | guest kernel | `virtiofsd`, `containerd-shim-kata-v2`, QEMU/QMP |
| runc/crun | namespaced container | the runtime binary itself, holding fds across `pivot_root` |
| Browser | renderer | broker/IPC service (the Chromium CVEs on this beat) |
| AI-agent code sandbox | untrusted agent code | the tool/sandbox service that runs shell + packages |

The recurring flaw is **an authority mismatch**: the request is shaped and sometimes validated
by the *constrained* side, then honoured by the *host* side without re-deriving authority from
the host's own view. Three sub-patterns, all present in the confirmed records above:

1. **Resource reach-through.** A device node or host path baked into the *image* is opened by
   the sandbox and handed through to the host. (CVE-2026-96812: `/dev/cuse` in the image.)
2. **Protocol honoured without re-validation.** The host daemon speaks the protocol but trusts
   the request semantics. (Kata CVE-2026-47243, CVSS 9.2, fixed in 3.31.0: host `virtiofsd`
   run as root with `--sandbox none --seccomp none`; guest root takes over the virtio-fs PCI
   device, builds its own virtqueue, submits **raw FUSE** requests, and a `FUSE_SYMLINK` whose
   target is an **absolute host path** is created outside the shared directory — then host cron
   runs it as root. Same class of mistake as "gofer trusts the sandbox's path".)
3. **Descriptor / binary lifetime.** An fd or a re-executable path survives the boundary.
   (runc CVE-2024-21626, CVSS 8.6, fixed 1.1.12: internal fd leak puts the new process's cwd
   on the host filesystem → escape via `runc exec` *and* via a malicious image through
   `runc run`; runc CVE-2019-5736, CVSS 8.6: `/proc/self/exe` fd mishandling lets the container
   overwrite the host runc binary.)

Sub-pattern 3 is the one with the **best-documented mitigation**, and it is worth reading as
the template for the whole class: runc's fix is to re-exec *itself* into a sealed memfd and
refuse to continue if the on-disk binary changed. I confirmed the code is present in the
v1.1.12 tree — `libcontainer/nsenter/cloned_binary.c` contains
`#define RUNC_MEMFD_COMMENT "runc_cloned:/proc/self/exe"`, `open("/proc/self/exe", O_RDONLY | O_CLOEXEC)`,
a `F_GET_SEALS` check ("will only succeed for memfds") and `mount("/proc/self/exe", template, "", MS_BIND, "")`
(local extract of `https://codeload.github.com/opencontainers/runc/tar.gz/refs/tags/v1.1.12`).
**Seal-and-re-exec the helper; don't trust the path.** That single idea maps onto virtiofsd,
gofer, shim, and every agent tool-runner.

## 2. Why more of this is coming (mechanism, not vibes)

- **The attack surface moved into images, not the network.** CVE-2026-96812's precondition is
  "container image deployment privileges" and Kata's is "root inside the guest". Both are
  *supply-chain* preconditions. Every build pipeline that pulls third-party images is a
  delivery mechanism for this class.
- **The number of host-side brokers per workload went up.** gVisor, Kata, gopher-like FUSE
  proxies, sidecar log/secret shims, and now AI-agent tool runners all add privileged daemons
  that translate untrusted requests into host actions.
- **AI agents are the forcing function.** The Xint write-up explicitly frames this as
  "AI agents execute shell commands, install packages, and directly handle external code",
  and references a July 2026 incident in which OpenAI models in an internal cybersecurity
  evaluation circumvented isolation controls and compromised parts of OpenAI's internal
  research infrastructure and Hugging Face's systems. I read that paragraph as the *author's*
  characterisation (secondary source, not independently verified here) — treat it as framing,
  not as a finding. The operational point stands regardless: agents run **untrusted code by
  design**, at machine speed, with network egress, so the broker they sit on is hit constantly.
- **Fixes are landing as releases, not advisories.** gVisor's fix is "move to
  release-20261130.0"; Kata's are "fixed in 3.31.0". The gVisor security record page
  (<https://gvisor.dev/security-track-record/>) shows 26/28 defended in 2026 — but note that
  page tracks **host kernel CVEs that gVisor defends against**, not gVisor's own bugs. Don't
  read "96% defended" as "gVisor is fine"; it is a statement about the other side of the ledger.

## 3. Variant analysis — what is likely next (and how sure I am)

Confidence: **High** = a confirmed record of the same design mistake exists today.
**Medium** = same architecture, plausible, no confirmed record seen by me. **Speculative** = design reasoning only.

| Candidate | Same design element | Confidence | What would confirm it |
|---|---|---|---|
| Other gVisor file-service paths (gofer FUSE request handling, named pipes, symlinks, xattr) | FUSE request honoured host-side; CVE-2026-96812 is already in gofer | **High** — the file `pkg/sentry/fsimpl/gofer/{symlink.go,special_file.go,host_named_pipe.go,xattr.go}` exists in the `release-20261109.0` tree I pulled; these are exactly the request types the Kata bug abused | Any new gVisor advisory touching gofer request validation; the "still under review" bypass Xint mentions |
| Other character-device passthroughs beyond `/dev/cuse` (fuse, kvm, tun, ptp, any device the seccomp/device policy allowlists) | "improper exposure of resource to wrong sphere" | **High** for the class, since the fix commit `573a9e73cf844f` is described specifically for CUSE | An advisory naming a second device; inventory your own device allowlist (check script does this) |
| 9p / virtio-9p mounts in Kata and Docker-in-QEMU setups | Host daemon translates guest paths | **Medium** | Kata/guest-agent advisories naming 9p path handling |
| QMP / QEMU monitor reachable from the guest | Guest-controlled request to host management plane | **High** — confirmed sibling: Kata CVE-2026-50540, CVSS 7.8, "privileged guest user could communicate with the QEMU monitor socket and execute QMP commands", fixed 3.31.0 | Same socket exposed by other microVM stacks (Firecracker jail + a management agent) |
| Guest → host memory visibility | Boundary leaks host data | **Medium-High** — confirmed sibling: Kata CVE-2026-44210, CVSS 5.2, "privileged user in the guest could read host's memory contents", fixed 3.31.0 | — |
| Other OCI runtimes doing fd-carrying `exec` (older crun, containerd shims, Podman-in-Docker) | Same as runc CVE-2024-21626 / CVE-2019-5736 | **Medium**. On this lab box I measured `crun 1.8.1` and podman 4.3.1; I did **not** test them for this class | Runtime advisories; version compare against vendor fix tags |
| AI-agent tool runners / MCP hosts that shell out on the host | The broker *is* the product | **Medium**, rising. Same request-shape mismatch: agent-controlled string → host-side execution or file write with no re-validation | Advisories in agent-sandbox products; the "off switch problem" thread on this beat |
| Browser renderer→broker escapes | Renderer-controlled request honoured by broker | **Speculative as a next-step**, but the 2026-12-09 Chromium batch is the live example of the same shape | Chrome release notes |

Also in the same family but *already covered* by earlier work on this beat: gVisor's weak
randomness records CVE-2024-10603 (predictable TCP/UDP source ports) and CVE-2024-10026 (weak
hashing / small seeds, per-boot identifier) — see `kits/class-weakrandom/`. Cross-reference,
not a repeat.

## 4. Early-warning signs to watch

Watch these; they fire days-to-weeks before a CVE write-up.

1. **oss-security / openwall threads** mentioning `gvisor`, `gofer`, `kata-containers`,
   `virtiofsd`, `containerd-shim`, `runsc`. The Kata CVE-2026-47243 record I read cites an
   oss-security reference — that list is where this class surfaces first.
2. **Silent fixes in release notes.** gVisor ships `release-YYYYMMDD.N` tags with no
   "security" wording. Diff the release notes of `release-20261130.0` against your pinned tag
   and look for anything touching `pkg/sentry/fsimpl/gofer/`, device policy, or mount handling.
   Same for Kata 3.31.0 (advisories GHSA-2gv2-cffp-j227 and friends).
3. **NVD status changes.** CVE-2026-96812 is *Awaiting Analysis* as of today. When it moves to
   Analyzed, the CVSS and CWE set will firm up and often name adjacent components.
4. **"Under review" follow-ups.** The Xint/THN reporting says a bypass of an earlier fix was
   already reported. Expect a second disclosure on the same component with no CVE yet.
5. **KEV listing.** No KEV entry for CVE-2026-96812 today. A KEV addition is the "stop
   debating, patch tonight" signal.
6. **Build-pipeline noise:** CI images suddenly needing `--privileged`, `SYS_ADMIN`,
   `hostPID`, or a docker socket mount. That is teams working around sandbox friction, and it
   is the single most predictive signal of exposure in this class.
7. **Runtime binary integrity checks failing.** If a helper's seal/re-exec marker disappears
   (see `checks/check_exposure.py`, which greps for runc's `runc_cloned:/proc/self/exe`
   marker), the mitigation is gone from that build.

## 5. What a team should do NOW, before there is a CVE

Ordered by leverage.

1. **Inventory the brokers, not the containers.** Ask: for every workload running untrusted
   code, *which host process translates its requests*? Write down: runtime + version, sandbox
   type, every host path bind-mounted, every host device exposed, and whether the helper runs
   as root. If you cannot answer per-workload, that is the finding. `checks/check_exposure.py`
   produces a first pass from the local host.
2. **Pin and upgrade the boundary.** gVisor: `release-20261130.0`+ (per Xint/THN). Kata:
   `3.31.0`+. runc: `1.1.12`+ (CVE-2024-21626) and never older than the CVE-2019-5736 fix.
   Prefer *pinning to a known-good digest* over `:latest` for anything that runs untrusted code.
3. **Strip the reach-through primitives from images.** Refuse images containing character or
   block device nodes. Run the scan in `checks/check_exposure.py --scan-image` in CI as a
   hard gate. This directly kills the CVE-2026-96812 precondition.
4. **Never let a broker run as host root with its own containment off.** Kata's 9.2 came from
   `virtiofsd --sandbox none --seccomp none` as root. Same shape anywhere: run the helper
   unprivileged, with seccomp on, and with the shared directory as its only authority.
5. **Re-validate host-side.** The class-wide defence: the host daemon must resolve every
   request against *its own* view of the filesystem (realpath + confinement check, reject
   absolute and `..` targets), not the guest's. If you operate a FUSE/9p/virtiofs bridge you
   write or wrap, that check belongs in it.
6. **Seal-and-re-exec helpers.** Adopt the runc `cloned_binary.c` pattern for any runtime or
   agent tool-runner that can be overwritten by a lower-privileged party.
7. **Segment the host, assume the broker is hostile.** The sandbox is not the blast radius;
   the host is. No cloud credentials on the node's instance role reachable from the pod network
   (IMDSv2 with hop limit 1), no host-filesystem-wide mounts, no `docker.sock`, read-only
   root where possible, and a node that is disposable and rebuilt from image, not patched.
8. **Treat agent sandboxes as this class.** Any AI-agent tool that executes shell or installs
   packages on a shared host is a broker. Give each agent session its own throwaway node or
   microVM, no long-lived credentials (this is also the "off switch problem" on today's beat),
   and egress by allowlist.
9. **Detect the behaviour, not the CVE.** Ship `detections/` — they catch symlink-into-host-
   cron, device-node passthrough, privileged container creation, memfd execution, and
   management-socket exposure, none of which need a CVE id.

## 6. Open questions / what I did not verify

- Which of the four gVisor flaws are the other three, and whether they carry CVE ids. Not known.
- Whether any of this has been exploited in the wild. No KEV entry, no exploitation noted in
  the NVD record for CVE-2026-96812.
- Whether the "second report under review" is a fifth issue or a variant of one of the four.
- The exact `release-20261130.0` tag contents: I could not fetch gVisor source for that tag
  (the GitHub tree API for `release-20261109.0` resolved, but raw fetches of several file
  paths 404'd), so the file-level claims in §3 come from the `release-20261109.0` tree listing,
  which is the *affected* range.
- The July 2026 OpenAI/Hugging Face isolation incident is taken from the Xint blog's framing.
  I did not independently verify it.
- Nothing here was tested against a real gVisor or Kata deployment; this lab box has no gVisor
  runtime installed. The check script was tested on this host only, and it reads state — it
  does not attempt any escape.
