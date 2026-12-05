/* test_lit.cpp - lit.h: the text comes back byte for byte, is not text in
 * the image, starts from the build stamp, and two literals of one length do
 * not share the memory xlit_keep() hands out. */
#include "test_harness.h"
#include <string.h>
#include "../src/lit.h"

static const char LONG_TEXT[] = "beacon-interpreter: include '%s' is not available (supported: beacon.h, windows.h, internal.h, stdlib.h, string.h, ctype.h, math.h, time.h, errno.h, stdbool.h)";

LIT(hello, "hello, operator");
LIT(long_one, "beacon-interpreter: include '%s' is not available (supported: beacon.h, windows.h, internal.h, stdlib.h, string.h, ctype.h, math.h, time.h, errno.h, stdbool.h)");
LIT(quote, "[-] beacon_config: host update needs from and to\n");
LIT(first, "same length");
LIT(second, "SAME LENGTH");

static unsigned long long fnv(const char * s, unsigned long long h) {
	while (*s) {
		h ^= (unsigned char)*s++;
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* the decode loop as xlit_text() runs it, under any seed: what comes out
 * of the stored bytes with that seed */
static void decode(char * out, const char * in, size_t n, unsigned long long seed) {
	unsigned long long h = seed;
	size_t i;
	for (i = 0; i < n; i++) {
		h = h * XLIT_MUL + XLIT_ADD;
		out[i] = (char)((unsigned char)in[i] ^ (unsigned char)(h >> 56));
	}
}

TEST(lit_puts_the_text_back) {
	LIT_PUT(a, hello);
	CHECK(strcmp(a, "hello, operator") == 0);
	CHECK(LIT_LEN(hello) == 15);
	CHECK(sizeof(a) == 16u);
	LIT_PUT(b, long_one);
	CHECK(strcmp(b, LONG_TEXT) == 0);
	CHECK(LIT_LEN(long_one) == 159);
	LIT_PUT(c, quote);
	CHECK(strcmp(c, "[-] beacon_config: host update needs from and to\n") == 0);
	CHECK(LIT_LEN(quote) == 49);
	CHECK(c[LIT_LEN(quote)] == '\0');
}

TEST(lit_is_not_text_in_the_image) {
	int same = 0;
	size_t i;
	for (i = 0; i < sizeof(hello.b); i++)
		if (hello.b[i] == "hello, operator"[i])
			same++;
	/* a key byte equals its text byte one time in 256: three of sixteen is
	 * a one-in-thirty-thousand build */
	CHECK(same <= 2);
	CHECK(memcmp(long_one.b, "beacon-interpreter", 18) != 0);
	/* the terminator is stored like any other byte: there is no NUL to find
	 * the end of the text by (one of the two may be a key byte of zero) */
	CHECK(long_one.b[sizeof(long_one.b) - 1] != 0 || hello.b[sizeof(hello.b) - 1] != 0);
}

TEST(lit_starts_from_the_build_stamp) {
	CHECK(XLIT_SEED == fnv(BUILDSTAMP_STRING, 0x8a5cd017b3e6f429ULL));
	CHECK(XLIT_SEED != 0x8a5cd017b3e6f429ULL);
	/* the same stored bytes under another stamp are not the text: a build's
	 * image is worth nothing to a rule that looks for what another build
	 * holds */
	{
		char buf[sizeof(long_one.b)];
		int differ = 0;
		decode(buf, long_one.b, sizeof(buf), XLIT_SEED ^ 1);
		for (size_t i = 0; i < sizeof(buf); i++)
			if (buf[i] != LONG_TEXT[i])
				differ++;
		CHECK(differ >= 100);
	}
}

TEST(lit_keep_hands_out_memory_that_stays) {
	const char * a = xlit_keep(first);
	const char * b = xlit_keep(second);
	CHECK(a != NULL && b != NULL);
	CHECK(a != b);
	CHECK(strcmp(a, "same length") == 0);
	CHECK(strcmp(b, "SAME LENGTH") == 0);
	/* the same memory again, the text still in it */
	CHECK(xlit_keep(first) == a);
	CHECK(xlit_keep(second) == b);
	CHECK(strcmp(a, "same length") == 0);
	CHECK(strcmp(b, "SAME LENGTH") == 0);
}
