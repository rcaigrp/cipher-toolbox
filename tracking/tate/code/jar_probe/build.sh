#!/bin/sh
# Build Tate's jar_probe against the project's util/jar.c.
#
# Usage:  ./build.sh [path-to-repo]
#         ./build.sh --asan
#
# jar_probe.c includes the project's own util/jar.h and links the project's
# util/jar.c, so the probe always tests the code that is in the clone, at the
# commit the clone is on. Only three util/ helpers are stubbed (stubs.c).
set -e

REPO=${1:-/home/mind/bots/cipher/tracking/tate/src}
ASAN=
if [ "$REPO" = "--asan" ]; then
	ASAN=1
	REPO=${2:-/home/mind/bots/cipher/tracking/tate/src}
fi

HERE=$(cd "$(dirname "$0")" && pwd)

CFLAGS="-std=gnu11 -O1 -g -Wall -Wextra -Wno-unused-parameter"
LIBS="-lz"
OUT="$HERE/jar_probe"

if [ -n "$ASAN" ]; then
	CFLAGS="$CFLAGS -fsanitize=address,undefined -fno-omit-frame-pointer"
	LIBS="$LIBS -fsanitize=address,undefined"
	OUT="$HERE/jar_probe_asan"
fi

echo "repo:  $REPO ($(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo '?'))"
gcc $CFLAGS \
	-I"$REPO/util" -I"$REPO/include" -I"$REPO" \
	-o "$OUT" \
	"$HERE/jar_probe.c" "$REPO/util/jar.c" "$REPO/util/string.c" "$HERE/stubs.c" \
	$LIBS
echo "built: $OUT"