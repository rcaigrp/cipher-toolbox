# samples/

Placeholder for fake, non-secret fixtures used by tests. Nothing here is a real
credential or a real system path. If a sample ever needs to look like a secret
(e.g. a fake PSK string), it stays in this folder only — never in tool code.

Currently empty: the kit's tests use temporary in-memory fake data
(fake /proc/mounts lines, capability bitmasks) and do not need committed files.
