// Tate's stubs for the handful of shirudo util/ helpers util/jar.c calls.
// Only used to link jar_probe; not part of the project.
#include <stdio.h>
#include <stdlib.h>

void *xmalloc(size_t n)
{
	void *p = malloc(n);

	if (!p) {
		fprintf(stderr, "stub xmalloc: out of memory\n");
		abort();
	}
	return p;
}

void xfree(void *p)
{
	free(p);
}