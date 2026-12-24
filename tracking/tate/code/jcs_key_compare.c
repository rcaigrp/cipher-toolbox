/* SPDX-License-Identifier: BSD-2-Clause
 * Standalone check of shirudo's json_key_compare() (util/json.c,
 * commit 816c1a347) against Python's code-point/UTF-16 ordering on
 * random Unicode key pairs. Not part of the project; Tate's local check.
 *
 * Build: gcc -O2 -o jcs_key_compare jcs_key_compare.c
 * Input (stdin, one pair per line, UTF-8, tabs not allowed in keys):
 *   <utf8-a>\t<utf8-b>   -> prints  "-1" "0" "1"
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t __u8;

static bool utf8_lead_above_surrogates(__u8 c) { return c == 0xee || c == 0xef; }
static bool utf8_lead_supplementary(__u8 c) { return c >= 0xf0; }

/* verbatim from util/json.c @ 816c1a347 */
int json_key_compare(const char *a, const char *b)
{
	size_t i = 0, start;
	__u8 x, y;

	while (a[i] && a[i] == b[i])
		i++;
	x = (__u8)a[i];
	y = (__u8)b[i];
	for (start = i; start && ((__u8)a[start] & 0xc0) == 0x80; start--)
		;
	if (start == i && utf8_lead_supplementary(x) &&
	    utf8_lead_above_surrogates(y))
		return -1;
	if (start == i && utf8_lead_above_surrogates(x) &&
	    utf8_lead_supplementary(y))
		return 1;
	return (int)x - (int)y;
}

int main(void)
{
	char line[4096];
	while (fgets(line, sizeof(line), stdin)) {
		char *tab = strchr(line, '\t');
		if (!tab)
			continue;
		*tab = 0;
		char *b = tab + 1;
		size_t n = strlen(b);
		while (n && (b[n-1] == '\n' || b[n-1] == '\r'))
			b[--n] = 0;
		int r = json_key_compare(line, b);
		printf("%d\n", r < 0 ? -1 : r > 0 ? 1 : 0);
	}
	return 0;
}
