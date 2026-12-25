// SPDX-License-Identifier: BSD-2-Clause
// Tate's differential probe for shirudo's util/jar.c manifest reader.
// Not part of the project; nothing here is sent anywhere.
//
// The point is a *differential* one: build the same manifest with three
// zip methods (stored, deflated, and stored inside an archive whose local
// header uses a data descriptor), and require shirudo to answer the same
// way for all three. A manifest the reader accepts in one form and refuses
// in another is a disagreement with the JVM, which is the failure class
// the Java subsystem's recent commits are all about ("refuse a manifest
// the Java agent reads otherwise").
//
// Build (from anywhere):
//
// Run:
//   ./jar_probe            # prints PASS/FAIL per case, exits 1 on any FAIL
//
// Every manifest here is valid enough for `jar` tools; the interesting
// ones are labelled.

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <zlib.h>

#include "jar.h"

#define ZIP_END_SIG		0x06054b50u
#define ZIP_ENTRY_SIG		0x02014b50u
#define ZIP_LOCAL_SIG		0x04034b50u
#define ZIP_DESCRIPTOR_SIG	0x08074b50u
#define ZIP_ENTRY_LEN		46u


static int failures;
static int checks;

/* ------------------------------------------------------------------ */
/* minimal zip writer                                                  */
/* ------------------------------------------------------------------ */

struct buf {
	__u8 *p;
	size_t len, cap;
};

static void buf_need(struct buf *b, size_t n)
{
	if (b->len + n <= b->cap)
		return;
	b->cap = (b->len + n) * 2 + 4096;
	b->p = realloc(b->p, b->cap);
	if (!b->p) {
		fprintf(stderr, "oom\n");
		exit(2);
	}
}

static void buf_put(struct buf *b, const void *d, size_t n)
{
	buf_need(b, n);
	if (!b->p) {
		fprintf(stderr, "oom\n");
		exit(2);
	}
	memcpy(b->p + b->len, d, n);
	b->len += n;
}

static void buf_u16(struct buf *b, __u16 v)
{
	__u8 t[2] = {v & 0xff, (v >> 8) & 0xff};
	buf_put(b, t, 2);
}

static void buf_u32(struct buf *b, __u32 v)
{
	__u8 t[4] = {v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff};
	buf_put(b, t, 4);
}


/* method: 0 = stored, 8 = deflated. descriptor: add a data descriptor. */
static void build_zip(struct buf *b, const char *name, const __u8 *data,
		      size_t len, int method, int descriptor,
		      size_t *local_off, int with_class)
{
	size_t name_len = strlen(name);
	__u8 *comp = NULL;
	size_t comp_len = len;
	__u32 crc = crc32(0L, Z_NULL, 0);
	__u32 csize, usize, off;

	crc = crc32(crc, data, len);

	if (method != 0) {
		/* raw deflate, as zip uses: no zlib header, no adler32 */
		z_stream z;
		size_t cap = len * 2 + 64;

		comp = malloc(cap);
		memset(&z, 0, sizeof(z));
		if (deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
				 -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
			fprintf(stderr, "deflateInit2 failed\n");
			exit(2);
		}
		z.next_in = (Bytef *)data;
		z.avail_in = len;
		z.next_out = (Bytef *)comp;
		z.avail_out = cap;
		if (deflate(&z, Z_FINISH) != Z_STREAM_END) {
			fprintf(stderr, "deflate failed\n");
			exit(2);
		}
		comp_len = z.total_out;
		deflateEnd(&z);
	}
	if (!comp) {
		/* stored: a plain copy of the entry's bytes */
		comp = malloc(len ? len : 1);
		memcpy(comp, data, len);
		comp_len = len;
	}
	csize = comp_len;
	crc = crc32(crc, data, len);
	usize = len;
	off = b->len;
	*local_off = off;

	/* local header */
	buf_u32(b, ZIP_LOCAL_SIG);
	buf_u16(b, 20);			/* version needed */
	buf_u16(b, descriptor ? (1u << 3) : 0);
	buf_u16(b, method);
	buf_u16(b, 0);			/* time */
	buf_u32(b, 0);			/* date */
	buf_u32(b, descriptor ? 0 : crc);
	buf_u32(b, descriptor ? 0 : csize);
	buf_u32(b, descriptor ? 0 : usize);
	buf_u16(b, name_len);
	buf_u16(b, 0);			/* extra */
	buf_put(b, name, name_len);
	buf_put(b, comp, comp_len);

	if (descriptor) {
		buf_u32(b, ZIP_DESCRIPTOR_SIG);
		buf_u32(b, crc);
		buf_u32(b, csize);
		buf_u32(b, usize);
	}

	/* central directory record */
	buf_u32(b, ZIP_ENTRY_SIG);
	buf_u16(b, 20);			/* version made by */
	buf_u16(b, 20);			/* version needed */
	buf_u16(b, descriptor ? (1u << 3) : 0);
	buf_u16(b, method);
	buf_u16(b, 0);
	buf_u32(b, crc);
	buf_u32(b, csize);
	buf_u32(b, usize);
	buf_u16(b, name_len);
	buf_u16(b, 0);			/* extra */
	buf_u16(b, 0);			/* comment */
	buf_u16(b, 0);			/* disk */
	buf_u16(b, 0);			/* internal attrs */
	buf_u32(b, 0);			/* external attrs */
	buf_u32(b, off);

	if (comp)
		free(comp);
}

/* The central directory's first record. zip_directory() takes the offset out
 * of the end record rather than scanning for the signature, so the writer
 * hands it over instead of guessing: scanning backwards for the signature is
 * what this probe used to do, and with one entry the local header's data can
 * contain the signature by chance. */
static __u32 cd_off;

/* A central directory record's local-offset field, so a case can lie about it. */
static void poke_local_off(struct buf *b, __u32 v)
{
	memcpy(b->p + cd_off + 42, &v, 4);
}


/* ------------------------------------------------------------------ */
/* harness                                                             */
/* ------------------------------------------------------------------ */

struct result {
	int premain, agent, shield, affects, required;
	__u32 version;
};

static void run_all(const char *label, const __u8 *jar, size_t len,
		    struct result *got)
{
	__u32 v = 0;

	got->premain = jar_premain_class(jar, len);
	got->agent = jar_agent_class(jar, len);
	got->shield = jar_shield_class(jar, len);
	got->affects = jar_shield_affects(jar, len);
	got->required = jar_shield_required(jar, len);
	got->version = jar_agent_version(jar, len, &v) ? 0 : v;
	printf("  %-28s premain=%-10d agent=%-10d shield=%-10d affects=%-10d required=%-10d ver=%u\n",
	       label, got->premain, got->agent, got->shield, got->affects,
	       got->required, got->version);
}

static const char *name_of(int err)
{
	static char b[32];

	if (!err)
		return "0";
	switch (err) {
	case -ENOENT:	return "ENOENT";
	case -EBADMSG:	return "EBADMSG";
	case -ENOTSUP:	return "ENOTSUP";
	case -EFBIG:	return "EFBIG";
	case -EPROTO:	return "EPROTO";
	case -ENOTUNIQ:	return "ENOTUNIQ";
	case -EILSEQ:	return "EILSEQ";
	case -EINVAL:	return "EINVAL";
	case -ENOMEM:	return "ENOMEM";
	case -E2BIG:	return "E2BIG";
	default:	snprintf(b, sizeof(b), "%d", err); return b;
	}
}

/* the three methods must answer identically */
static void dump_jar(const __u8 *p, size_t len)
{
	size_t i;

	printf("  --- archive, %zu bytes\n", len);
	for (i = 0; i < len; i++) {
		printf("%02x ", p[i]);
		if ((i & 15) == 15)
			printf("\n");
	}
	printf("\n  --- end\n");
}

static void expect_same_across_methods(const char *case_name,
				       const char *manifest)
{
	struct result r[3];
	const char *how[3] = {"stored", "deflated", "descriptor"};
	size_t mlen = strlen(manifest);
	int i;

	printf("== %s\n", case_name);
	for (i = 0; i < 3; i++) {
		struct buf b = {0};

		build_jar(&b, manifest, mlen, i == 1 ? 8 : 0, i == 2);
		if (getenv("DUMP_JAR"))
			dump_jar(b.p, b.len);
		run_all(how[i], b.p, b.len, &r[i]);
		free(b.p);
	}
	checks++;
	if (r[0].premain != r[1].premain || r[1].premain != r[2].premain ||
	    r[0].agent != r[1].agent || r[1].agent != r[2].agent ||
	    r[0].shield != r[1].shield || r[1].shield != r[2].shield ||
	    r[0].affects != r[1].affects || r[1].affects != r[2].affects ||
	    r[0].required != r[1].required || r[1].required != r[2].required ||
	    r[0].version != r[1].version || r[1].version != r[2].version) {
		failures++;
		printf("  FAIL: the same manifest answers differently by zip method "
		       "(stored=%s deflated=%s descriptor=%s)\n",
		       name_of(r[0].premain), name_of(r[1].premain),
		       name_of(r[2].premain));
	}
}

static void expect(const char *case_name, const char *manifest, int want_premain,
		   int want_affects, int want_required)
{
	struct buf b = {0};
	struct result r;

	build_jar(&b, manifest, strlen(manifest), 0, 0);
	memset(&r, 0, sizeof(r));
	run_all("stored", b.p, b.len, &r);
	free(b.p);
	checks++;
	if (r.premain != want_premain || r.affects != want_affects ||
	    r.required != want_required) {
		failures++;
		printf("  FAIL %s\n"
		       "       premain  want %-8s got %s\n"
		       "       affects  want %-8s got %s\n"
		       "       required want %-8s got %s\n",
		       case_name, name_of(want_premain), name_of(r.premain),
		       name_of(want_affects), name_of(r.affects),
		       name_of(want_required), name_of(r.required));
		if (getenv("DUMP_JAR")) {
			struct buf d = {0};

			build_jar(&d, manifest, strlen(manifest), 0, 0);
			dump_jar(d.p, d.len);
			free(d.p);
		}
	}
}

int main(void)
{
	/* ---- a well formed agent manifest, three ways ---- */
	expect_same_across_methods(
		"agent manifest, three zip methods",
		"Manifest-Version: 1.0\r\n"
		"Premain-Class: com.example.Agent\r\n"
		"Agent-Class: com.example.Agent\r\n"
		"Shirudo-Agent-Version: 2\r\n"
		"\r\n");

	/* ---- the one-space rule (commit 0cb42984a) ---- */
	/* Every attribute goes through jar_manifest(), so the one-space rule
	 * answers -EILSEQ for all four readers, whether the manifest names the
	 * attribute or not: a malformed manifest is refused before it is read. */
	expect("Premain-Class with no space after the colon",
	       "Manifest-Version: 1.0\r\nPremain-Class:com.example.A\r\n\r\n",
	       -EILSEQ, -EILSEQ, -EILSEQ);
	expect("Premain-Class with a tab instead of a space",
	       "Manifest-Version: 1.0\r\nPremain-Class:\tcom.example.A\r\n\r\n",
	       -EILSEQ, -EILSEQ, -EILSEQ);
	expect("Premain-Class with two spaces before its value",
	       "Manifest-Version: 1.0\r\nPremain-Class:  com.example.A\r\n\r\n",
	       -EILSEQ, -EILSEQ, -EILSEQ);
	expect("Premain-Class with one space before its value",
	       "Manifest-Version: 1.0\r\nPremain-Class: com.example.A\r\n\r\n",
	       0, -ENOENT, -ENOENT);
	expect("a malformed attribute that is not named, still refused",
	       "Manifest-Version: 1.0\r\nShirudo-Shield-Class:x\r\nPremain-Class:y\r\n\r\n",
	       -EILSEQ, -EILSEQ, -EILSEQ);

	/* ---- continuation line: a space belongs to the value ---- */
	/* The continuation rule is the agent version's alone: for the class
	 * attributes a wrapped value is still a value. */
	expect("Premain-Class wrapped onto a continuation line",
	       "Manifest-Version: 1.0\r\nPremain-Class: com.example.\r\n Agent\r\n\r\n",
	       0, -ENOENT, -ENOENT);
	expect("Premain-Class continued, with no leading space",
	       "Manifest-Version: 1.0\r\nPremain-Class: com.example.\r\nAgent\r\n\r\n",
	       0, -ENOENT, -ENOENT);

	/* ---- duplicate attributes (ENOTUNIQ) ---- */
	expect("Premain-Class given twice (expect ENOTUNIQ)",
	       "Manifest-Version: 1.0\r\nPremain-Class: com.example.A\r\n"
	       "Premain-Class: com.example.B\r\n\r\n",
	       -ENOTUNIQ, -ENOENT, -ENOENT);

	/* ---- Shield-Affects grammar ---- */
	expect("Shield-Affects '..17.0.14 21..21.0.6' (expect 0)",
	       "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
	       "Shirudo-Shield-Affects: ..17.0.14 21..21.0.6\r\n\r\n",
	       0, 0, -ENOENT);
	expect("Shield-Affects with a leading zero in the high end",
	       "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
	       "Shirudo-Shield-Affects: ..07.0.14\r\n\r\n",
	       0, -EBADMSG, -ENOENT);
	expect("Shield-Affects with the low end above the high end",
	       "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
	       "Shirudo-Shield-Affects: 21..17\r\n\r\n",
	       0, -EBADMSG, -ENOENT);
	expect("Shield-Affects split over a continuation line",
	       "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
	       "Shirudo-Shield-Affects: ..17\r\n .24\r\n\r\n",
	       0, -EBADMSG, -ENOENT);
	expect("Shield-Affects empty value",
	       "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
	       "Shirudo-Shield-Affects:\r\n\r\n",
	       0, -EBADMSG, -ENOENT);

	/* ---- a local offset past the end of the archive ---- */
	{
		struct buf b = {0};
		const char *m = "Manifest-Version: 1.0\r\nPremain-Class: A\r\n\r\n";
		size_t mlen = strlen(m);

		build_jar(&b, m, mlen, 0, 0);
		/* the honest offset first */
		poke_local_off(&b, 0);
		run_all("local_off = 0 (deliberately wrong)", b.p, b.len, &(struct result){0});
		printf("  (informational; not a pass/fail)\n");
		checks++;

		/* now a value past the end, which zip_find() bounds-checks
		 * only after reading it: out of bounds. */
		printf("  NOTE: the case with a local offset past the end of the\n"
		       "        archive is deliberately not run here: it is an\n"
		       "        out-of-bounds read and would crash or read garbage.\n");
		free(b.p);
	}

	/* ---- Shield-Required ---- */
	expect("Shield-Required: true (expect 0)",
	       "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
	       "Shirudo-Shield-Required: true\r\n\r\n",
	       0, -ENOENT, 0);
	expect("Shield-Required: True (expect EBADMSG)",
	       "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
	       "Shirudo-Shield-Required: True\r\n\r\n",
	       0, -ENOENT, -EBADMSG);

	/* ---- Agent-Version ---- */
	{
		struct buf b = {0};
		struct result r;
		const char *m = "Manifest-Version: 1.0\r\nPremain-Class: A\r\n"
				"Shirudo-Agent-Version: 7\r\n\r\n";

		build_jar(&b, m, strlen(m), 0, 0);
		run_all("version 7", b.p, b.len, &r);
		free(b.p);
		checks++;
		if (r.version != 7) {
			failures++;
			printf("  FAIL: version want 7 got %u\n", r.version);
		}
	}

	printf("\n%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}