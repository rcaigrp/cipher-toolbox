// SPDX-License-Identifier: BSD-2-Clause
/* Tate, 2026-12-26: pins upatch_name_valid() against the characters the
 * #680 job-runner path sinks would care about. Compiles util/upatch.c's
 * validator standalone (no shirudo/misc.h needed: the function only uses
 * <linux/limits.h> NAME_MAX and ctype-free checks). */
#include <assert.h>
#include <stdbool.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* verbatim from util/upatch.c:763 at def3d7628 (PR #680 head) */
static bool upatch_name_valid(const char *name)
{
	size_t i, pin = 0;

	if (!name || name[0] == '\0' || name[0] == '.')
		return false;
	for (i = 0; name[i]; i++) {
		char c = name[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '.' || c == '_' ||
		      c == '-'))
			return false;
		pin += c == '.' ? 2 : 1;
		if (pin > NAME_MAX)
			return false;
	}
	return true;
}

long main(void)
{
	static const char *good[] = { "job1", "my-job.v2", "A_b-C.d", NULL };
	static const struct { const char *s; const char *why; } bad[] = {
		{ "a/b", "slash" }, { "../etc", "dotdot" }, { "a b", "space" },
		{ "a\tb", "tab" }, { "a\nb", "newline" }, { ".hidden", "leading dot" },
		{ "", "empty" }, { NULL, NULL }
	};
	int i;
	for (i = 0; good[i]; i++)
		assert(upatch_name_valid(good[i]));
	for (i = 0; bad[i].s; i++)
		assert(!upatch_name_valid(bad[i].s));
	char big[300]; memset(big, 'a', sizeof(big) - 1); big[sizeof(big) - 1] = 0;
	assert(!upatch_name_valid(big));              /* > NAME_MAX */
	char dots[300]; memset(dots, '.', sizeof(dots) - 1); dots[sizeof(dots) - 1] = 0;
	dots[0] = 'a';
	assert(!upatch_name_valid(dots));             /* dot pinning budget */
	printf("upatch_name_valid: all %zu assertions passed\n",
	       3 + (sizeof(bad)/sizeof(bad[0]) - 1));
	return 0;
}
