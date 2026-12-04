# Design note: der_store ownership (#484)

## Problem
`util/keys.c` keeps a process-global `static struct der_entry der_store[8 * KEYS_MAX]` with a monotonic `der_stored` counter. `der_keep()` returns -E2BIG once 8*KEYS_MAX distinct certificate DER blobs have been stored, and there is no release/reset path. A long-lived process loading many cert sets (e.g. re-enrolling under a new config) exhausts the store and fails with -E2BIG regardless of per-set lifecycle.

## Options
1. Per-set ownership: store DER on the trusted_set struct, freed on set unload. Pro: no global growth. Con: changes the public API (`keys_cert_der()` by digest), larger refactor.
2. Reset/evict API: add `keys_der_reset()` called when the set is unloaded. Minimal change; Pro: small; Con: correctness depends on caller discipline; re-use after reset can still exhaust.
3. Raise cap: simply larger static array. Pro: trivial; Con: still unbounded over a long process lifetime; memory grows.

## Recommendation
Option 2 as a minimal fix (reset on set unload), then Option 1 as the long-term design. Until then, document that the store is process-lifetime and sized for N sets.

## Status: draft, not sent. Code not changed.
