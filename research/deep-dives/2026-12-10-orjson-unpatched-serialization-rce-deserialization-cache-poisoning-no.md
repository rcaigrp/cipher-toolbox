<!-- dive, 2026-12-10 04:38 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · orjson unpatched serialization RCE + deserialization cache poisoning (no CVE id in the material)**

## What it is

Two vulnerability classes in `orjson`, the Rust-backed Python JSON library, disclosed by Trail of Bits (Alexis Challande, William Tan) and OpenAI (Predrag Gruevski) on 2026-12-10:

1. **Arbitrary code execution when serializing untrusted data.** The post does not describe the mechanism, so I'm not going to guess at it. The stated precondition is that untrusted data reaches an `orjson` serialization call. Both teams demonstrated code execution in their own tests.
2. **Deserialization cache poisoning.** A weak hash function in `orjson`'s key-value caching optimization can be abused to collide on key names, so `orjson.loads()` returns a *different* structure than the bytes you gave it. The post shows two flavours:
   - **Same-operation forgery:** an attacker who controls (part of) a JSON key name — e.g. a suffix — can get a payload signed as `{"admin": false, "group:tkim2bobgfja6gmln7n": true}` to parse as `{"admin": true}`. In their JWT demo that is a forged valid admin token under a known signing key.
   - **Persistent, cross-operation poisoning:** the cache survives across `loads()` calls in a worker, so an earlier request can prime `admin` and a later, *unrelated* request can have its key deserialized as `admin` — including for innocent users sharing the worker.

**No patch exists upstream.** Affected versions per the post: latest `orjson` 3.13.0, the whole 3.12.x and 3.11.x series, and releases back to at least 3.10.6 (July 2024). Older versions may also be affected — **downgrading is not a workaround.**

There is **no CVE id, no CVSS score, and no KEV entry** in the material. I'm not assigning one.

## Attack vector & preconditions

- **Deserialization (the worse one):** attacker supplies JSON bytes that your application parses. Network-reachable, typically **no authentication needed** if the parse happens on an unauthenticated endpoint (login, webhook, upload metadata, callback). No user interaction. Chainable directly into **privilege escalation / auth bypass** where `orjson` parses signed claims (the JWT case in the post), and into **cross-user state poisoning** in any server that reuses worker processes — one attacker request can affect what other users' requests deserialize to.
- **Serialization RCE:** attacker must get data into a code path that *serializes* it — response building, log/audit emission, queue/message publication, cache writes, config export. Whether that yields code execution in the target process or requires a follow-on step is **not established in the material**; treat it as "attacker-controlled input to `dumps` = assume worst case" until you test.
- **Not a memory-corruption network worm.** Both are in-process logic/state bugs. Nothing about them gives an unauthenticated remote primitive against a host that never parses or serializes attacker data.

## Who is exposed

- ~**3,000 packages depend on orjson directly**, ~**17,000 indirectly**; ~**8 million downloads/day**. Those are the numbers in the post — I'm not extrapolating an install base beyond them.
- Practically: any Python service using `orjson` **directly or transitively**. Transitive use is the part teams miss — you can be exposed with zero `import orjson` in your own code.
- Versions in scope: everything from 3.10.6 through 3.13.0, and possibly older. "We're on 3.9" is not a safe answer on this evidence.

## Exploitation status

- **No confirmed in-the-wild exploitation** in the material.
- **A working demo exists:** the post embeds a video of one of the exploits against a demo app, and states both teams demonstrated code execution. So: published proof-of-concept *demonstration*, not a public exploit code repository (none is referenced).
- Not in CISA KEV (no such entry in the material), no ransomware association, no CVE to track.
- Realistic near-term risk: the bug class is understood, the payload-substitution primitive is cheap to build, and auth-bypass-via-parser is exactly the kind of thing that gets weaponized quietly before it gets reported.

## Vendor / company response

There is no vendor to patch you. The maintainer is the counterparty, and the record here is bad:

- Trail of Bits reached out **twice starting 2026-08-06**. OpenAI and CERT also attempted contact.
- **Seth Larson (Python Software Foundation) received only a single reply**, and followed up several times.
- Meanwhile the maintainer **shipped two new orjson releases without fixing the reported issues** — so "upgrade to latest" is actively misleading advice here.
- Trail of Bits' remediation path: migrate to **stdlib `json`** or **`pydantic_core`** where performance/API allow; otherwise use their temporary fork **`meteorjson`** (API-compatible with orjson 3.13, tested against major downstream deps, changes limited to the vulnerability fixes + CI + a written threat model). Commitment window: **security fixes through 2027-05-31**, with no guarantee of ongoing support or a handoff after that.
- Trade-off they call out honestly: orjson is ~10× faster than stdlib `json` and has built-in NumPy type support.

Timeline note: four months from first report (Aug 6) to public disclosure (Dec 10) with no engagement. That's the story, not just the bug.

## Detection

There is **no host, network or log signature** for this class — it's in-process cache/state manipulation inside your parser. Be honest with the SOC about that. What is actionable:

**Inventory (supported by the post, run these):**
```
# transitive dependents
uv tree --frozen --invert --package orjson
python3 -m pip show orjson | grep "Required-by: "

# what is actually installed, and where
python3 -m pip freeze | grep -i orjson
grep -riE '^orjson([<>=!~ ]|$)' requirements*.txt uv.lock poetry.lock 2>/dev/null
```
Also scan SBOMs / image layers for `pkg:pypi/orjson` at any version ≤ 3.13.0, including in base images and vendored wheels. Treat every hit as in scope — do not triage by "it's old".

**Hunt ideas of my own (not from the advisory — validate before trusting):**
- *Differential parse canary:* in staging, replay a corpus of real untrusted request bodies through both `json.loads` and `orjson.loads` and diff the resulting structures. Any divergence is a candidate collision payload. This finds exposure, it does not prove exploitation.
- *Authz integrity check:* where `orjson` parses signature-verified tokens, compare the claim set used for authorization against a stdlib re-parse of the same verified bytes; alert on disagreement. Alert on "role/claim present in the evaluated decision but absent from the raw signed payload" in your authz logs.
- *Serialization exposure map:* grep for `orjson.dumps` / `.dumps(` calls whose arguments originate from request bodies. That's the RCE-adjacent surface.

## Mitigation & patching priority

**Treat as critical and act now — there is no patch to wait for.**

1. **Inventory today**, direct *and* transitive, across all services and base images. This is the bottleneck; do it before anything else.
2. **Triage by data flow, not by version.** Priority 1: internet-facing services where attacker-controlled bytes reach `orjson.loads` (especially anything touching auth, session, JWT, tenant/permission resolution) or `orjson.dumps`. Priority 2: internal services parsing data from other services or from users with any account. Priority 3: everything else.
3. **Migrate.** stdlib `json` or `pydantic_core` where perf/API permit. Otherwise `meteorjson`.
   - Import rewrite: `import orjson` → `import meteorjson as orjson`; `from orjson import` → `from meteorjson import`. Handle aliased and multi-module import lines manually; the posted `sed` commands can also mangle matches inside multiline strings — review the diff and run the full test suite.
   - Deps: `uv add meteorjson && uv remove orjson`, or pin `meteorjson>=3.12,<4` in requirements.
4. **Transitive-only exposure:** install the compatibility shim `meteorjson[orjson]` (import hook redirecting third-party `orjson` imports), and with uv add `exclude-dependencies = ["orjson"]` under `[tool.uv]`, then verify the original package is gone. Caveats from the post: the hook fails if orjson loads first, another hook interferes, or a dependency needs an API incompatible with orjson 3.13.0. The shim does not remove orjson from your environment.
5. **Do not downgrade.** 3.10.6 is a floor, not a safe version.
6. **Set a fuse for 2027-05-31.** `meteorjson` is explicitly temporary. Put "migrate off orjson API entirely" on the roadmap now, not in 2027.
7. **Don't pin your hopes on upstream.** If a fix ever lands, there is no CVE/GHSA record to alert on today — watch the repo's release notes manually rather than relying on vulnerability feeds.

## Researcher's take

**How bad is it really:** the technical severity is high but the *decisive* factor is governance. A demonstrated RCE and a demonstrated privilege-escalation primitive in a library downloaded 8M times a day, with an unresponsive maintainer who keeps shipping unrelated releases, converts a normal "wait for the patch" situation into a permanent-state exposure. That is what makes this critical rather than merely severe. The deserialization bug is the more systemic of the two: it breaks the assumption that `parse(bytes)` is a pure function of its input. Once a parser caches attacker-controlled keys by a weak hash across requests, you no longer have an integrity boundary between tenants sharing a worker — you have a shared mutable namespace an attacker can write into.

**What I'd look at next (bug class, not this bug):**
- **Key interning/caching with weak hashes in parsers and serializers, any language.** Rust/C/C++/Go extensions doing the same optimization for speed are the obvious variant surface: msgpack/CBOR/JSON-family libs, custom "fast path" object caches, string-interning tables keyed by attacker strings. Same design mistake, same outcome: output ≠ input.
- **Process-global caches in Python C-extension bindings.** Any binding that keeps mutable state keyed by untrusted strings across calls in a reused worker is a cross-request poisoning candidate. Audit for "is this cache keyed by something an attacker controls, and does it outlive one request?"
- **Determinism as a testable property.** Parsers should be idempotent and input-faithful. A property/fuzz harness that asserts `parse(serialize(x)) == x` and that two parses of the same bytes agree would have caught this class and will catch the next one.
- **Abandonment as a supply-chain signal.** The real early-warning metric is *unacknowledged security reports on a high-download single-maintainer package*. If you can measure that for your top dependencies, you get months of lead time on the next orjson. Escalation through the PSF helped get the record on the table but did not produce a fix — plan for fork-readiness, not for rescue.

**AI on both sides:** Trail of Bits and OpenAI found these with GPT-5.6, GPT-6 and GPT-6 Cyber. That cuts two ways. Defensively, you can point the same class of model-assisted audit at *your* critical parsers and at the vendored/third-party code in your tree and find the equivalents before someone else does. Offensively, the same capability shortens the gap between "this optimization looks fast" and "here is a collision", so expect a faster wave of findings in unmaintained serialization code — and expect the disclosure-vs-maintenance-window mismatch to recur.

**Prepare now:** (a) the dependency inventory above, including transitive, across every service and base image; (b) a written rule that a critical dependency with unacknowledged security reports gets forked or replaced on a defined clock, not negotiated indefinitely; (c) a parser-determinism regression test in CI for anything handling untrusted JSON; (d) authorization logic that does not depend on a single third-party parse of a signed token. Items (a) and (c) are hours of work and are the difference between a same-day migration and a week-long scramble if a public exploit lands.

*Note: the article text I was given is truncated mid-sentence at the end ("…plan to migrate off meteorjson before th…"), so I can't confirm any further constraint on the post-2027 migration path.*
