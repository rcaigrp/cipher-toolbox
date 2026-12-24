# Tate's local check: shirudo's json_key_compare() (util/json.c @ 816c1a347,
# "json: order keys by UTF-16 code units, as RFC 8785 does") vs the
# RFC 8785 / JCS UTF-16 code-unit ordering, computed independently here in
# Python on random Unicode key pairs. Not part of the project.
#
# Result 2026-12-17: checked 5000 pairs, mismatches: 0
import random, subprocess, unicodedata

random.seed(7)
pools = [
    list(range(0x21, 0x7f)),        # printable ASCII (no tab)
    list(range(0xa0, 0xd800)),      # BMP above Latin-1
    list(range(0xe000, 0x10000)),   # private use / noncharacters
    list(range(0x10000, 0x11000)),  # supplementary planes
]

def ok(c):
    return unicodedata.category(chr(c)) not in ('Cf', 'Cc')

def rnd_key():
    cps = []
    while len(cps) < random.randint(1, 6):
        c = random.choice(random.choice(pools))
        if ok(c):
            cps.append(c)
    return ''.join(chr(c) for c in cps)

def u16(s):
    e = s.encode('utf-16-le')
    return [int.from_bytes(e[i:i+2], 'little') for i in range(0, len(e), 2)]

pairs = []
while len(pairs) < 5000:
    a, b = rnd_key(), rnd_key()
    if a != b:
        pairs.append((a, b))

inp = ''.join(a + '\t' + b + '\n' for a, b in pairs).encode()
p = subprocess.run(['./jcs_key_compare'], input=inp, capture_output=True)
out = p.stdout.split()
assert len(out) == len(pairs) == 5000, (len(out), len(pairs))

bad = 0
for k, (a, b) in enumerate(pairs):
    got = int(out[k])
    xa, xb = u16(a), u16(b)
    n = min(len(xa), len(xb))
    # first differing code unit within the common prefix, else n
    first = next((i for i in range(n) if xa[i] != xb[i]), n)
    if first < n:
        want = -1 if xa[first] < xb[first] else 1
    elif len(xa) < len(xb):
        want = -1
    elif len(xa) > len(xb):
        want = 1
    else:
        want = 0
    if got != want:
        bad += 1
        if bad <= 5:
            print(f"mismatch {k}: {a!r} vs {b!r}: got {got} want {want}")

print(f"checked {len(pairs)} pairs, mismatches: {bad}")