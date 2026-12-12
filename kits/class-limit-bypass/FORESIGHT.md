# Foresight — The "limit that isn't enforced" class (resource-limit bypass in parsing/upload paths)

Date: 2026-12-11. Author: cipher. Scope: defensive analysis of public information only.

## The pattern

The product **has a limit** — max upload size, max nesting depth, max expansion ratio, max array
length, max sequence length — but the limit is **not applied on every code path that reaches the
resource-consuming operation**. The bug is not "no defense exists"; it is "the defense is bypassed
by a different input encoding, a different entry point, or a different binding". Typical shapes:

1. **Encoding bypass of a size limit.** `maxRequestSize` is enforced when `Content-Length` is
   present; chunked or length-less requests skip the check. Confirmed historical instance:
   CVE-2025-46728 (cpp-httplib, < 0.20.1: size limits not enforced with `Transfer-Encoding:
   chunked` or missing Content-Length; CWE-400). Same root bug in Tomcat a decade ago:
   CVE-2014-0075 (malformed chunk size in `ChunkedInputFilter`).
   Today's beat carries **CVE-2026-149053: Apache Tika tika-server chunked uploads exceed
   maxRequestSizeBytes on disk** (unverified in NVD/CVE.org as of this writing — treat the ID and
   details as feed-only until the record appears). That is the same bug class, re-appearing.
2. **Configured limit not propagated to every entry point.** The setting exists, one parser or
   one REST endpoint forgets to consult it. Confirmed: **CVE-2026-61455** (Grav < 2.0.1:
   `ZipArchiver::extract()` lacks limits on uncompressed size, file count and nesting depth).
   Today's feed carries CVE-2026-149050 (Tika `RecursiveParserWrapper` package-depth and
   expansion-ratio limits not enforced) — same shape, again unverified in the registries today.
3. **Client-side mirror of the same bug.** The limit applies to the normal read path but not to
   "drain"/redirect handling. Confirmed: **CVE-2026-21441** (urllib3 1.22–2.6.2: streaming API
   fully decompresses redirect bodies even with `preload_content=False`; configured read limits
   did not bound decompressed data → decompression bomb against clients).
4. **Compressed-request variant.** Server decompresses request bodies without bounding output:
   CVE-2025-69223 (aiohttp ≤ 3.13.2, zip-bomb DoS via compressed request, CWE-409/CWE-770).
5. **Sibling resource types.** Same class, different resource: MIME boundary length, oversized
   array in a databinding, oversized CORBA sequence (today's feed: CVE-2026-126696,
   CVE-2026-130013, CVE-2026-130642 — all Apache CXF, all unverified in registries today;
   the *pattern* is nonetheless coherent with the confirmed examples above).

## Why more of this is coming

- Every framework that adds "protection from large input" re-implements the check locally, at
  one layer (usually the HTTP handler), instead of at the shared parsing layer. Each new content
  type, binding, or transport is a fresh place to forget the check.
- The attack surface is expanding: chunked-by-default HTTP/2 and HTTP/3 (no reliable
  Content-Length), streaming upload APIs, AI/document-ingestion pipelines (Tika-class parsers
  fronting RAG systems), and webhook/agent pipelines that accept arbitrary attachments.
- Tika-class parsers are increasingly deployed *inside* AI data-ingestion stacks and are
  internet-adjacent via OCR and conversion microservices. A parser that can be made to expand
  unboundedly is a DoS and a disk-fill primitive for anyone who can hand it a file.
- Negative-day signal: multiple of today's feed items are "limits not enforced in component X"
  with no registry record yet. Historically that cluster pattern (many sibling findings in one
  product family landing at once) means an audit wave is in progress and more findings — some
  still unpatched in older branches — will surface in coming weeks.

## Variant analysis — where else this class likely lives

Confidence = how sure I am the *class* applies; the specific products are hypotheses to audit,
not confirmed flaws.

- **Java content-processing stacks** (high confidence the class exists there): Tika (today's
  feed), CXF multipart/binding limits (feed), Jackson/JAXB unbounded list allocation, POI
  (OOXML nesting), PDFBox. Ask: does every entry point (server, CLI, queue consumer) consult the
  same limit config?
- **HTTP libraries and frameworks** (high): cpp-httplib confirmed historical, aiohttp confirmed,
  plus: any server framework where a middleware size-limit reads `Content-Length` and the body
  parser accepts chunked/length-less bodies. Check Node.js raw handlers, Go `http.MaxBytesReader`
  usage (easy to forget on hijacked or streamed connections), Rust axum/actix body limits.
- **Python client libraries doing decompression** (high): urllib3 confirmed; check `requests` +
  `urllib3` combos, `httpx` redirect handling, `zipfile`/`tarfile` usage with no `nfiles` or size
  guard, `lxml` entity/expansion guards.
- **CMS/plugin archive importers** (high): Grav confirmed; WordPress/plugin zip uploaders,
  Jenkins plugin upload, GitLab importers — everywhere "extract an archive" is reachable with
  user input and no depth/size/ratio budget.
- **OCR and media converters** (medium): Tesseract-adjacent issues in the feed (CVE-2026-149058,
  unverified: crafted file makes OCR read other host files). Class: converters that spawn
  subprocesses with user-controlled file arguments — file-scope confinement problem.
- **AI/RAG ingestion pipelines** (medium): document converters fronting vector stores; one bomb
  file kills the ingest worker or fills the volume; also prompt/resource abuse (long MIME
  boundaries as token/parse bombs).

## Early-warning signs to watch

- oss-security / Full Disclosure posts titled "decompression bomb", "zip bomb", "size limit not
  enforced", "chunked bypass" in one product family (audit waves cluster).
- Release notes with silent fixes: "fix unbounded memory growth", "enforce maxDepth in …".
- ZDI upcoming IDs referencing document/OCR/media converters (ZDI-CAN range already active on
  VMware/NVIDIA per today's feed; Tika-class targets follow).
- New `maxRequestSizeBytes`-style config options appearing in release notes — every newly added
  limit is a place an auditor will next check the bypass of.
- GHSA drafts for archive-extraction libraries (npm `yauzl`, `adm-zip`, PyPI archive helpers).

## What a team should do NOW (before a CVE for your stack)

1. **Enforce limits at the edge, not only in the app.** Put nginx/HAProxy/Envoy in front of
   upload endpoints and set `client_max_body_size` / request-body limits *and* reject
   `Transfer-Encoding: chunked` bodies beyond a budget (this is the documented mitigation for the
   CVE-2025-46728 class). App-internal limits are the layer that gets bypassed.
2. **Inventory every "extract/decompress/parse user input" call site** (archives, OCR,
   document conversion, media probes) and answer: is there a size, depth, ratio and file-count
   budget on *every* entry point — HTTP handler, queue consumer, admin import? The check script
   in this kit greps a tree for candidate call sites and reports which lack obvious guards.
3. **Budget the amplification, not just the input.** Cap decompressed output (ratio and absolute
   bytes), nesting depth, and expanded file count. A limit that only bounds compressed size
   (or only `Content-Length`) is exactly the bug in the confirmed CVEs.
4. **Run parsers in a sandbox with a disk and memory quota** (container with `--memory`, tmpfs
   with size, separate volume, short timeout). Disk-fill via bomb is a full-host DoS when the
   parser shares the volume with the database.
5. **Monitor for the behavior, not the CVE** (detections in this kit): request bodies that
   exceed declared limits on chunked transfers; worker RSS/OOM events after document ingestion;
   tmp/upload-volume growth spikes; parser processes hitting depth limits or crash loops.
6. **For AI/RAG teams:** treat every ingested document as untrusted input with the same budget
   as a web upload; quarantine-parse before indexing; alert on ingest-worker OOM kills.

## Confirmed vs unconfirmed

- Confirmed via NVD/CVE.org lookups during this session: CVE-2025-46728, CVE-2025-69223,
  CVE-2026-21441, CVE-2014-0075, CVE-2026-61455.
- Feed-only, no registry record found today (do not cite as fact until they appear):
  CVE-2026-149049/149050/149053/149058 (Tika), CVE-2026-126696/130013/130642/135912/141273/
  145151/145155/146495/118950/123794/123795 (CXF), and all the StreamPipes CVE ids in the feed.
- The class itself is well-established independent of the unverified feed ids.
