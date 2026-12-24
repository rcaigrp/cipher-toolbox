# Foresight — the kernel sysfs/configfs attribute-handler UAF / double-free class

Date: 2026-12-22 · Author: cipher · Status: defensive research only, no exploit code.

Every CVE fact below was verified against NVD records with the CVE lookup tool on 2026-12-22.
Anything taken only from the beat feed or a third-party site that I could **not** verify against an
official record is marked **(unconfirmed)**. Nothing here is exploitable detail; this is bug-class
analysis and hardening.

---

## The pattern

The Linux kernel exposes almost every tunable, secret and device object through a **sysfs** or
**configfs** attribute: a `store()` (write) and often a `show()` (read) handler per file under
`/sys/...` or `/sys/kernel/config/...`. The recurring design mistake behind a whole family of memory-
safety CVEs is this:

> A handler **reads, frees, or reassigns a heap pointer** that lives in kernel memory **without
> holding the subsystem's own lock**, and a second execution context reaches the same pointer at the
> same moment. The reader or second writer then dereferences a **stale (freed) pointer** — a
> use-after-free, or (when two writers both free) a **double free**.

Two independent reasons the window exists, and they are the whole point of this class:

1. **Locking asymmetry** — `show()`/`store()` are frequently written by different people or at
   different times. One takes a lock (`device_lock`, `s_umount`, a mutex); the other does not. The
   unlocked path can read or free while the locked path is mid-update.
2. **kernfs does not serialise concurrent writes to the same attribute.** Two processes that each
   `open()` the *same* attribute file and write to it are **not** serialised by the VFS/kernfs layer
   against each other. So even when there is no show/store split, two parallel writers can both enter
   a `store()` handler and both free/reassign the pointer. This is stated explicitly in the NVMe
   sysfs report (see below) and is the mechanism that turns a "just admin can write it" attribute into
   a corruption bug.

The impact is usually a **local privilege-escalation primitive** (a privileged user or a process that
holds a capability such as `CAP_SYS_ADMIN` corrupts kernel heap), occasionally reachable from the
network when the attribute sits on a **target/fabric** that a remote peer can drive.

### Verified records (all cross-checked against NVD with the CVE tool during review)

| CVE | Component | CWE | CVSS | Mechanism | Published |
|---|---|---|---|---|---|
| CVE-2026-89831 | f2fs `critical_task_priority` sysfs store | — | — (no CVSS in NVD yet) | store updates checkpoint/GC kthread scheduling state without `s_umount`; races remount/teardown paths stopping those threads | 2026-09-16 |
| CVE-2025-71274 | rpmsg core `driver_override_show()` | 362 | 7.8 HIGH | `show()` reads `driver_override` without `device_lock`; `store()` frees it under lock → UAF | 2026-05-06 |
| CVE-2026-139677 | kernfs `kernfs_fop_readdir()` holds `kernfs_rwsem` across `dir_emit()` | — | — (no CVSS in NVD yet) | **Adjacent to this class, not the same bug:** the sysfs read path holds the one per-machine kernfs lock while copying to userspace, so a page fault during `getdents(2)` stalls every create/remove/rename under memory pressure. Keep it in mind because it is the *same kernfs layer* this class depends on; it is a lock-scope/DoS issue, not an unlocked show/store UAF. | 2026-11-30 |
| CVE-2025-21943 | gpio-aggregator driver attribute handlers | 362 | 4.7 MEDIUM | handlers touch module-global resources without holding a module reference, so the module can unload underneath them | 2025-04-01 |

Closest confirmed nvmet anchor (verified, NVD): **CVE-2026-99441**, CVSS 8.8 HIGH, published 2026-11-19, is a UAF in `nvmet-auth`
between two *auth commands* (`AUTH_SEND` deriving a `dhchap_skey` while a concurrent `AUTH_RECEIVE`
frees it) — same subsystem, same missing-serialisation theme, but it is a *command-path* race, not an
attribute-handler race. It confirms the NVMe target auth code has a serialisation problem more broadly.

### The live disclosure driving this kit (unconfirmed as a CVE)

The beat feed lists two items titled "Linux Kernel All Supported Versions — NVM Express (NVMe)
DH-HMAC-CHAP …":

- *…Secret Sysfs Attributes Permit a Concurrent-Write **Double Free***
- *…Authentication Accepts an **Unvalidated Controller-Supplied Diffie-Hellman Public Value***

I could **not** find an NVD/CVE record for the sysfs double-free in the time available, so treat the
CVE id, score and exact fixed versions as **unconfirmed**. What I did confirm is the reporter and the
mechanism from the Full Disclosure archive (seclists.org/fulldisclosure/2026/Dec/57), quoted verbatim:

> "NVM Express (NVMe) sysfs attribute handlers for the host- and controller-side … DH-HMAC-CHAP
> authentication secrets **read, free, and reassign the stored secret pointer without holding a lock,
> while the kernel's sysfs/kernfs layer does not, itself, serialise concurrent writes to the same
> attribute made through distinct open file descriptions.**" … "Two local, privileged [users] — the
> attribute is admin-write-only … so this requires `CAP_SYS_ADMIN`" …

A companion report (freenode.net, 2026-12-22, "Three flaws reported in Linux NVMe host and auth code")
describes the reporter (Daniel Owens) filing three defects to the NVMe host/auth code around the same
time: an NVMe-over-Fibre-Channel teardown refcount UAF, an **unlocked secret pointer** (the sysfs one
above), and an **unchecked Diffie-Hellman public value** (the crypto-validation one). The DH-public-value
item is a **variant**: a remote/fabric controller handing the host a peer public key that the host uses
without validating — a classic missing-input-validation bug in an authentication handshake, in the same
new NVMe TLS/CHAP auth code that also produced CVE-2026-99441.

---

## Why more of this is coming

- **The auth surface is new and hot.** NVMe-TLS and DH-HMAC-CHAP auth were added to the kernel not long
  ago and are being hardened in public now (confirmed: CVE-2026-99441 in nvmet-auth, plus the
  pending sysfs report above; CVE-2026-89831 turned out to be an f2fs bug, not an nvmet one). New code + new locking rules + public review
  = more findings. This is negative-day material: the reporter has already posted to Full Disclosure
  with fixed-version numbers before any CVE id exists.
- **The anti-pattern is everywhere.** `sysfs`/`configfs` attributes that own heap memory and have a
  show/store pair with asymmetric locking are a coding idiom found in thousands of drivers. Every one is
  a candidate until proven locked. Any driver that stores a `kstrdup`'d string or a `kmalloc`'d blob in
  a struct field and exposes it through `DEVICE_ATTR`/`CONFIGFS_ATTR` should be assumed guilty.
- **The kernfs-no-serialisation rule is non-obvious.** Many maintainers write `store()` handlers as if
  "only one admin will ever write this," which is false. That false assumption regenerates the bug.
- **configfs targets are remotely driven.** nvmet configfs is fed by a userspace target admin
  (`nvmetcli`), which in turn can be driven over the fabric admin interface. The closest confirmed
  nvmet-auth UAF, CVE-2026-99441, scores 8.8 HIGH from NVD — the same subsystem carrying the highest
  severity in this class.

## Likely next (variant analysis — how sure I am)

High confidence these share the design and are worth auditing for the *same* unlocked show/store or
unserialised-two-writer pattern:

- **`nvmet` TLS/PSK/CHAP configfs attributes** beyond the one already fixed — `psk`, `psk_hex`,
  `dhchap_key`, `ctrl_loss_tmo`, and the new TLS keyring attributes. (Same file, same lock discipline.)
- **`f2fs` sysfs tuning attributes** generally (`critical_task_priority` is one; the whole
  `/sys/fs/f2fs/<dev>/` set shares the `s_umount` assumption).
- **`rpmsg`/generic `driver_override`** — the `driver_override` attribute is duplicated across many
  bus/driver trees; where a hand-rolled `show()` copies the lockless idiom you get the rpmsg bug again.
- **`fsl-mc`** `driver_override_show()` — reported in the same window (CVE-2026-23221, third-party
  listing, **unconfirmed** against NVD in this session).
- **Any subsystem using `*_string_attr` / `*_show`/`*_store` macro pairs** that store into a struct
  field freed elsewhere. This is the grep-for-it class.
- **GPIO-aggregator-style handlers** that mutate module-global state (module list, refcount) without
  taking the module reference.
- **Other fabric/target auth code** (iSCSI `iser`, `target_core`, RDMA-CM) that adopted the same
  show/store idiom for secrets — the NVMe lessons should be checked for copy-paste into peers.

I am **not** claiming any specific untested driver is currently vulnerable; the audit method below is
how a team finds out.

## Early-warning signs to watch

- **Full Disclosure / oss-security** posts titled "Linux Kernel All Supported Versions — <subsystem> …
  Concurrent …" — that exact title format is this reporter's (Daniel Owens) and is negative-day signal.
  Watch `seclists.org/fulldisclosure` and `openwall.com/lists/oss-security`.
- **git.kernel.org stable backports** touching `drivers/nvme/target/auth.c`,
  `drivers/nvme/host/auth.c`, `fs/f2fs/super.c`, `drivers/rpmsg/*`, `drivers/bus/fsl-mc/*` with commit
  messages containing "race", "serialize", "without holding", "double free", "use-after-free".
- **NVMe-TLS / DH-HMAC-CHAP** release notes and the linux-nvme list — new auth features land here.
- **ZDI upcoming** advisories for kernel subsystems with `AV:P`/`AV:N` and privilege-escalation scope.
- **KASAN/lockdep** regressions in syzkaller dashboards for the affected subsystems.

---

## What a team should do NOW, before a CVE/patch exists

**Inventory / questions to ask**
1. Do we run **NVMe-oF targets** (nvmet) or **NVMe/TLS / DH-HMAC-CHAP** anywhere? Which kernel? Are we on
   a tracked stable line the reporter named?
2. Which hosts/containers are given **`CAP_SYS_ADMIN`**, or can write `/sys` and `/sys/kernel/config`?
   This class is a *privileged-local → kernel* escalation, so the question is "who already has root-ish
   reach inside a container or a target admin shell."
3. Is `/sys` or configfs **writable from inside unprivileged containers**? (It should not be.)
4. Do we expose a **remote target admin** interface (nvmet over the fabric) to anyone but trusted admins?

**Hardening**
- **Drop `CAP_SYS_ADMIN`** from containers/VMs that do not need it; use fine-grained capabilities. The
  double-free needs `CAP_SYS_ADMIN`-class write access to the attribute — remove the precondition.
- **Do not mount `/sys/kernel/config` or bind-mount `/sys` writable into containers**; keep target config
  host-only.
- **Restrict NVMe-oF/TLS auth** to mutually-authenticated, network-segmented admin planes; do not let an
  untrusted peer drive target attributes.
- **Kernel hardening that raises the cost of heap corruption**: `CONFIG_SLAB_FREELIST_HARDENED`,
  `CONFIG_SLAB_FREELIST_RANDOM`, `CONFIG_HARDENED_USERCOPY`, `CONFIG_STATIC_USERMODEHELPER`, and keep
  `KASAN`/`lockdep` on in test/staging kernels so the race is caught before prod.
- **Patch to the fixed stable lines** the reporter lists once they are published, and subscribe to the
  linux-nvme stable backports.

**Monitoring**
- Alert on `nvmet` configfs attribute writes and on any `store()` to the attributes above from
  unexpected processes (Sigma rules in `detections/`).
- Alert on `CAP_SYS_ADMIN` being granted to a workload that has no business having it.
- Watch for **slab-use-after-free / double-free KASAN splats** naming `nvmet`, `f2fs`, `rpmsg`,
  `driver_override`, `gpio-aggregator` — that is the bug actually firing.

**Check script:** `check_exposure.py` (read-only) reports, on *this* machine, whether it runs an
nvmet/target or fabric, whether configfs/sysfs are writable in the current mount namespace, and which
attributes of the class exist so an admin can confirm exposure by hand. Run it with `--help`.

---

## Audit method (how to find the next one — defensive)

For each subsystem, grep for the anti-pattern rather than waiting for a CVE:

- attributes whose `store()` does `kfree(p); p = kstrdup(...)` or `p = kmalloc(...)` **without** a
  `mutex_lock`/`device_lock` held across the free+reassign;
- `show()` functions that `return p` / `sprintf(buf, ..., p)` **without** the lock the `store()` takes;
- `CONFIGFS_ATTR` store handlers that assume single-writer;
- handlers touching **module-global** state without `try_module_get`.

This is a code-review/hunt exercise for the team's own tree — it is not, and this kit does not include,
any code to trigger the bug.
