# listener-diff

Compare local TCP/UDP listeners (via `ss -H -lntu` snapshots) to detect new or
removed exposed services — a quick pre/post change check for a host.

## Install

No dependencies. Python 3.7+ and `ss` (iproute2).

## Usage

```
python3 listener_diff.py <baseline> [<current>]
```

- `baseline` — snapshot captured earlier (`ss -H -lntu > baseline.txt`)
- `current` — optional second snapshot; defaults to a live `ss -H -lntu`

Output: `No listener changes.` (exit 0), or `ADDED`/`REMOVED` lines (exit 1).
Usage/parse errors: exit 2. Read-only; never modifies the host.

## Example

```
ss -H -lntu > /tmp/base.txt
# ... change happens ...
python3 listener_diff.py /tmp/base.txt
```

## Test

```
python3 -B -m unittest -v test_listener_diff.py
```
