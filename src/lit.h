/* lit.h - text that has to come out of the beacon, but must not sit in the
 * image as text.
 *
 * A message the operator reads, a format string, a prototype the interpreter
 * parses: the words are part of the feature and stay as they are, but in
 * .rdata they are what a rule is written on. LIT() turns a literal into the
 * same bytes XORed with a key stream that starts from the build stamp (every
 * CI run a different one), folded at compile time. LIT_PUT() writes the text
 * back into a buffer of the caller - the stack, for a message that is
 * printed and dropped - and xlit_keep() into memory that stays, for text
 * another component keeps a pointer to.
 *
 * The literal is used in one place only: the initializer of a constexpr
 * variable. Written anywhere else - as an argument of a call that folds, for
 * example - and the compiler puts it in the image anyway (bofpe_names.h,
 * 90bb776). */
#pragma once
#include <stddef.h>
#include "buildstamp.h"

template <size_t N, int Tag> struct Xlit { char b[N]; };

#define XLIT_MUL 0x5851f42d4c957f2dULL
#define XLIT_ADD 0x14057b7ef767814fULL

static constexpr unsigned long long xlit_seed() {
	const char * s = BUILDSTAMP_STRING;
	unsigned long long h = 0x8a5cd017b3e6f429ULL;
	while (*s) {
		h ^= (unsigned char)*s++;
		h *= 0x100000001b3ULL;
	}
	return h;
}
static constexpr unsigned long long XLIT_SEED = xlit_seed();

/* the key stream is stepped the same way here and in xlit_text: one step per
 * byte, the top byte of the state is the key. The terminating NUL is a byte
 * like any other, so the image holds neither the text nor its length. */
template <size_t N, int Tag> static constexpr Xlit<N, Tag> xlit(const char (&s)[N]) {
	Xlit<N, Tag> o = {};
	unsigned long long h = XLIT_SEED;
	for (size_t i = 0; i < N; i++) {
		h = h * XLIT_MUL + XLIT_ADD;
		o.b[i] = (char)((unsigned char)s[i] ^ (unsigned char)(h >> 56));
	}
	return o;
}

template <size_t N, int Tag> static void xlit_text(char (&out)[N], const Xlit<N, Tag> & l) {
	unsigned long long h = XLIT_SEED;
	size_t i;
	for (i = 0; i < N; i++) {
		h = h * XLIT_MUL + XLIT_ADD;
		out[i] = (char)((unsigned char)l.b[i] ^ (unsigned char)(h >> 56));
	}
}

/* decode once into memory that stays, and hand out that memory. Tag is what
 * keeps two literals of the same length apart (LIT numbers them by line). */
template <size_t N, int Tag> static const char * xlit_keep(const Xlit<N, Tag> & l) {
	static char buf[N];
	static int done = 0;
	if (!done) {
		xlit_text(buf, l);
		done = 1;
	}
	return buf;
}

#define LIT(name, text) static constexpr Xlit<sizeof(text), __LINE__> name = ::xlit<sizeof(text), __LINE__>(text)
#define LIT_LEN(name) ((int)(sizeof((name).b) - 1))
#define LIT_PUT(buf, name) char buf[sizeof((name).b)]; ::xlit_text(buf, name)
