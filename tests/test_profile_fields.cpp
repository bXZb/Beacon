/* The HTTP field slots of a profile (uri, parameters, headers) have to hold a
 * client_max_post_get_size chunk at the official ceiling - 4096 bytes - once
 * encoded, and the request URI built from them keeps all of it (#286: the slots
 * were 1024 bytes, so a 4096-byte chunk left as its first 1023 characters and
 * the team server threw every chunk away).
 *
 * The client programs are hand-assembled in the format apply() parses - the one
 * c2profile Program.java writes: big-endian ints, strings as
 * [length incl. NUL][bytes]. "mask; base64url" turns n bytes into
 * ceil((n + 4) * 4 / 3) characters: 4 is the mask key, the padding is cut.
 *
 * Only the interface the beacon had before the fix is used here, so the same
 * file runs against the old code (and fails) as against the new one. */
#include "test_harness.h"
#include <stdio.h>
#include <string.h>
#include "channel_http_common.h"
#include "encoders.h"
#include "settings_blob.h"

/* opcodes of the client programs (profile.cpp keeps its own names) */
#define OP_PARAMETER   0x5
#define OP_HEADER      0x6
#define OP_BUILD       0x7
#define OP_URI_APPEND  0xc
#define OP_BASE64URL   0xd
#define OP_MASK        0xf

/* host profile field types (hostprof.cpp) */
#define HP_HOST        1
#define HP_POST_URI    10
#define HP_POST_PARAM  11
#define HP_POST_HEADER 12

/* xor_encode takes its mask key from the beacon's generator (commands.cpp);
 * a fixed key is all a host test needs */
unsigned int bigger_rand() { return 0x5A5A5A5Au; }

static void put_u16(unsigned char * p, unsigned int v) {
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)(v & 0xff);
}
static void put_u32(unsigned char * p, unsigned long v) {
	p[0] = (unsigned char)(v >> 24);
	p[1] = (unsigned char)(v >> 16);
	p[2] = (unsigned char)(v >> 8);
	p[3] = (unsigned char)(v & 0xff);
}
static unsigned char * prog_int(unsigned char * q, unsigned int v) {
	put_u32(q, v);
	return q + 4;
}
static unsigned char * prog_str(unsigned char * q, const char * s) {
	int n = (int)strlen(s) + 1;   /* the NUL travels with the string */
	put_u32(q, (unsigned long)n);
	memcpy(q + 4, s, (size_t)n);
	return q + 4 + n;
}
static unsigned char * hp_field(unsigned char * q, unsigned short type, const char * s) {
	int n = (int)strlen(s) + 1;
	put_u16(q, type);
	put_u16(q + 2, (unsigned short)n);
	memcpy(q + 4, s, (size_t)n);
	return q + 4 + n;
}

static int encoded_len(int n) {
	return ((n + 4) * 4 + 2) / 3;
}

static const char BASE[] = "/api/v1/Telemetry/Id/";
#define CHUNK (4096 + 32)       /* response length the team server saw for a 4096-byte chunk */
#define URI_ROOM 65536          /* the old code built the URI into 1024 bytes; give it room to show */

static char   myuri[URI_ROOM];
static char   data[CHUNK];

/* the settings block: a host profile for cdn.example (when wanted) and the
   http-post client program; then the terminator */
static int bake_settings(const unsigned char * program, int plen, int with_host_profile) {
	static unsigned char blob[4096];
	unsigned char * q = blob;
	memset(blob, 0, sizeof(blob));
	if (with_host_profile) {
		unsigned char * len_at;
		unsigned char * start;
		put_u16(q, SETTING_HOST_PROFILES);
		put_u16(q + 2, 3);
		len_at = q + 4;
		start = q + 6;
		q = hp_field(start, HP_HOST, "cdn.example");
		q = hp_field(q, HP_POST_URI, "/submit.php");
		q = hp_field(q, HP_POST_PARAM, "z=9");
		q = hp_field(q, HP_POST_HEADER, "X-Post: 1");
		put_u16(len_at, (unsigned short)(q - start));
	}
	put_u16(q, SETTING_C2_POSTREQ);
	put_u16(q + 2, 3);
	put_u16(q + 4, (unsigned short)plen);
	memcpy(q + 6, program, (size_t)plen);
	q += 6 + plen;
	settings_bake(blob, (int)(q - blob) + 16);
	hostprof_reload();
	strcpy(http_current_host, with_host_profile ? "cdn.example" : "no.such.host");
	return (int)(q - blob);
}

/* the program the reference profile uses for http-post.client.output, with one
   of the three non-body terminators */
static int build_program(unsigned char * program, unsigned int terminator, const char * name) {
	unsigned char * q = program;
	q = prog_int(q, OP_BUILD);
	q = prog_int(q, 1);
	q = prog_int(q, OP_MASK);
	q = prog_int(q, OP_BASE64URL);
	q = prog_int(q, terminator);
	if (name != NULL)
		q = prog_str(q, name);
	return (int)(q - program);
}

/* no host profile, no transform program: settings have to be initialised
   before anything reads them (setting_ptr walks a table settings_init sets up) */
static void no_settings() {
	settings_bake_empty();
	strcpy(http_current_host, "no.such.host");
}

/* run one program over data[] through apply() the way http_post_maybe does */
static void run_apply(unsigned int terminator, const char * name, profile * p) {
	unsigned char program[64];
	int plen = build_program(program, terminator, name);
	no_settings();
	memset(p, 0, sizeof(*p));
	profile_setup(p, CHUNK);
	_snprintf(p->uri, 1024, "%s", BASE);
	apply((char *)program, plen, p, "1234", 4, data, CHUNK);
}

TEST(uri_append_slot_holds_a_4096_byte_chunk) {
	profile p;
	int want = (int)strlen(BASE) + encoded_len(CHUNK);
	CHECK(want > 1023);
	memset(data, 'A', sizeof(data));
	run_apply(OP_URI_APPEND, NULL, &p);
	CHECK((int)strlen(p.uri) == want);
	CHECK(strncmp(p.uri, BASE, strlen(BASE)) == 0);
	profile_free(&p, CHUNK);
}

TEST(header_slot_holds_a_4096_byte_chunk) {
	profile p;
	int want = (int)strlen("X-Data: ") + encoded_len(CHUNK) + 2;
	CHECK(want > 1023);
	memset(data, 'A', sizeof(data));
	run_apply(OP_HEADER, "X-Data", &p);
	CHECK((int)strlen(p.headers) == want);
	CHECK(strncmp(p.headers, "X-Data: ", 8) == 0);
	CHECK(strcmp(p.headers + want - 2, "\r\n") == 0);
	profile_free(&p, CHUNK);
}

TEST(parameter_slot_holds_a_4096_byte_chunk) {
	profile p;
	int want = (int)strlen("?d=") + encoded_len(CHUNK);
	CHECK(want > 1023);
	memset(data, 'A', sizeof(data));
	run_apply(OP_PARAMETER, "d", &p);
	CHECK((int)strlen(p.parameters) == want);
	CHECK(strncmp(p.parameters, "?d=", 3) == 0);
	profile_free(&p, CHUNK);
}

TEST(netbios_encoded_4096_byte_chunk_fits_too) {
	profile p;
	unsigned char program[64];
	unsigned char * q = program;
	int want;
	/* netbios is the most expensive official encoding: two characters a byte */
	want = (int)strlen(BASE) + 2 * (CHUNK + 4);
	CHECK(want > 8192);
	memset(data, 'A', sizeof(data));
	q = prog_int(q, OP_BUILD);
	q = prog_int(q, 1);
	q = prog_int(q, OP_MASK);
	q = prog_int(q, 0x8);            /* netbios */
	q = prog_int(q, OP_URI_APPEND);
	no_settings();
	memset(&p, 0, sizeof(p));
	profile_setup(&p, CHUNK);
	_snprintf(p.uri, 1024, "%s", BASE);
	apply((char *)program, (int)(q - program), &p, "1234", 4, data, CHUNK);
	CHECK((int)strlen(p.uri) == want);
	profile_free(&p, CHUNK);
}

TEST(small_chunk_keeps_its_wire_shape) {
	profile p;
	unsigned char program[64];
	int plen;
	/* 96 bytes is the official default chunk: this is what every beacon sent
	   before the fix and it must not change */
	no_settings();
	memset(&p, 0, sizeof(p));
	profile_setup(&p, 96);
	_snprintf(p.uri, 1024, "%s", BASE);
	plen = build_program(program, OP_URI_APPEND, NULL);
	apply((char *)program, plen, &p, "1234", 4, data, 96);
	CHECK((int)strlen(p.uri) == (int)strlen(BASE) + encoded_len(96));
	profile_free(&p, 96);
}

TEST(request_uri_is_the_slot_with_its_parameters) {
	unsigned char program[64];
	profile p;
	int plen = build_program(program, OP_PARAMETER, "d");
	int want = (int)strlen(BASE) + (int)strlen("?d=") + encoded_len(CHUNK);
	CHECK(want > 1023);
	memset(data, 'A', sizeof(data));
	bake_settings(program, plen, 0);
	memset(myuri, 0, sizeof(myuri));
	memset(&p, 0, sizeof(p));
	http_assemble_request(&p, myuri, BASE, SETTING_C2_POSTREQ, "1234", 4, data, CHUNK, 1);
	CHECK((int)strlen(myuri) == want);
	CHECK(strncmp(myuri, BASE, strlen(BASE)) == 0);
	profile_free(&p, CHUNK);
}

TEST(host_profile_uri_comes_before_the_appended_data) {
	unsigned char program[64];
	profile p;
	int plen = build_program(program, OP_URI_APPEND, NULL);
	int want = (int)strlen("/submit.php") + encoded_len(CHUNK) + (int)strlen("?z=9");
	memset(data, 'A', sizeof(data));
	/* cdn.example has a host profile with its own http-post uri: the data is
	   appended after that uri, not dropped when the uri is swapped in */
	bake_settings(program, plen, 1);
	memset(myuri, 0, sizeof(myuri));
	memset(&p, 0, sizeof(p));
	http_assemble_request(&p, myuri, BASE, SETTING_C2_POSTREQ, "1234", 4, data, CHUNK, 1);
	CHECK(strncmp(myuri, "/submit.php", 11) == 0);
	CHECK((int)strlen(myuri) == want);
	CHECK(strcmp(myuri + (int)strlen(myuri) - 4, "?z=9") == 0);
	CHECK(strstr(p.headers, "X-Post: 1") != NULL);
	profile_free(&p, CHUNK);
}

/* ---- beyond the ceiling: refuse and say so, never send a cut field ----
 * 16 KB netbios-encoded is 32K characters - the uri slot holds 16384. Only a
 * profile outside the official range gets here (client_max_post_get_size is
 * capped at 4096, and command_shell_chunk clamps to it); the point is that it
 * is loud. */
static char   big[16384];
static int    g_posted_error;
static char   g_posted_text[256];
static int    g_nested;       /* the poster answers a post with another http_assemble_failed */
static int    g_posts;

/* the one poster the failure path uses - not among the stubs in
   test_datastore.cpp, and nothing else in this file posts */
void post_error_s(int error, char * text) {
	g_posts++;
	g_posted_error = error;
	if (text != NULL)
		_snprintf(g_posted_text, sizeof(g_posted_text), "%s", text);
	if (g_nested)
		http_assemble_failed(1);
}

TEST(oversized_field_is_refused_not_cut) {
	profile p;
	unsigned char program[64];
	int plen;
	int rv;

	memset(big, 'A', sizeof(big));
	no_settings();
	memset(&p, 0, sizeof(p));
	profile_setup(&p, (int)sizeof(big));
	_snprintf(p.uri, HTTP_FIELD_MAX, "%s", BASE);
	plen = build_program(program, OP_URI_APPEND, NULL);
	rv = apply((char *)program, plen, &p, "1234", 4, big, (int)sizeof(big));
	/* refused, and nothing of the data reached the slot: it still holds the
	   base uri alone - not a cut prefix of the data */
	CHECK(rv == -1);
	CHECK((int)strlen(p.uri) == (int)strlen(BASE));
	profile_free(&p, (int)sizeof(big));
}

TEST(assemble_request_reports_the_refusal) {
	unsigned char program[64];
	profile p;
	int plen;
	int rv;

	memset(big, 'A', sizeof(big));
	plen = build_program(program, OP_URI_APPEND, NULL);
	bake_settings(program, plen, 0);
	memset(myuri, 0, sizeof(myuri));
	memset(myuri, 'Z', 8);
	memset(&p, 0, sizeof(p));
	g_posted_error = 0;
	g_posted_text[0] = '\0';
	rv = http_assemble_request(&p, myuri, BASE, SETTING_C2_POSTREQ, "1234", 4, big, (int)sizeof(big), 1);
	/* the request is refused as a whole: nothing half-built is left in myuri */
	CHECK(rv == 0);
	CHECK(myuri[0] == 'Z');
}

TEST(refusal_is_reported_with_the_overflow_error) {
	g_posted_error = 0;
	g_posted_text[0] = '\0';
	http_assemble_failed(4128);
	CHECK(g_posted_error == ERROR_HTTP_FIELD_OVERFLOW);
	CHECK(strstr(g_posted_text, "4128") != NULL);
}

/* the error frame itself can be refused (it is queued and sent like any other
 * frame): posting it must not post another, and so on */
TEST(a_refused_error_frame_does_not_recurse) {
	g_posted_error = 0;
	g_posts = 0;
	g_nested = 1;
	http_assemble_failed(100);
	/* the first post happened; the one it triggered from inside the poster did not */
	CHECK(g_posts == 1);
	g_nested = 0;
}
