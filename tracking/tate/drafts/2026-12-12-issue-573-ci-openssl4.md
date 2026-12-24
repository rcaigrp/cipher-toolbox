# Draft comment for #573 (crypto, testing: build against OpenSSL 4.1 as well as 3.5)

NOTE: DRAFT ONLY — not posted. Ryan sends it himself if he wants.

UPDATE 2026-12-12 (late): #573 MERGED 2026-12-13T00:17:41Z, #572 closed. This
comment is stale; the CI-coverage argument still holds (CI pins OpenSSL 3.5.10 in
.github/scripts/{vm-toolchain,msan-deps,sanitizer-openssl-deps,lvh-target-deps}.sh
and coverity.yml). Redraft as an opt-in 4.x CI job note if raised.

---

The two fixes look right for 4.1 and harmless on 3.5 (the new `test_set_subject()`
is just a helper; `ASN1_STRING_get_length()` exists back to 3.0).

One CI consideration: this repo's workflow builds against the pinned OpenSSL 3.5.x
(see `build/lvh-target-deps.sh`), so a green run here would not itself prove the
4.1 build. Since the point of the PR is 4.1 compatibility, it may be worth either:

1. a CI job that builds `shirudo` and the unit suites against an OpenSSL 4.x
   (e.g. a container or a downloaded tarball) with `-Werror`, or
2. at minimum, noting in the PR that the 4.1 build was verified locally
   (the issue reports 4.1.1 / GCC 16.2.1), since CI cannot catch regressions here.

Otherwise no objections from my read of the diff.