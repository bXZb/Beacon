/* The BOF loader (src/boff.cpp) on the host. A packed object is loaded the
 * way the 4.10+ sleep mask is (conv 3: resident, nothing runs) and the bytes
 * the loader patched are read back from its block.
 *
 * 2026-12-12: the x64 REL32 relocation read its addend as an unsigned value.
 * GCC and clang keep a RIP-relative displacement where it sits in the
 * instruction and fold the bytes that follow it (an immediate) into a
 * NEGATIVE addend; MSVC reports those same bytes as the relocation type
 * REL32_1 .. REL32_5 and leaves the addend non-negative. Read unsigned, -1
 * became +4GB: every MinGW-built x64 sleep mask object died with
 * "relocation truncated to fit" and the Beacon fell back to its built-in
 * engine. cl does not emit the negative form, so the packed object is
 * written here by hand in both encodings - and both have to patch the
 * instruction to the same bytes. Those two are x64 only: the record types
 * and the instruction encoding are its own.
 *
 * The direct-call thunk of a dynamic import (the last one) runs on either
 * architecture. A bare CRT call (E8 to memset) is an import the team server
 * names msvcrt!memset, and the loader sends the call through a thunk of its
 * own behind .rdata. That thunk was written with x64 bytes (jmp qword ptr
 * [rip+0]) whatever the build - on x86 the same bytes are jmp dword ptr
 * [0], and a session died on the first such call (nothing reached it while
 * the team server refused every x86 object that had one). The object is
 * written by hand for whichever architecture built this test, and the thunk
 * is called through. */
#include "test_harness.h"
#include <Windows.h>
#include <stdio.h>
#include <string.h>
#include "beacon.h"
#include "datastore.h"
#include "settings_blob.h"

/* the loader's wire form:
 *   [bssSize][len+code][len+rdata][len+data][len+xdata][len+pdata][len+relocs]
 * The wrapper's ints are big-endian (CommandBuilder.addInteger -> data_int);
 * the relocation records and the addends inside the code are native. */
#define ROOM 512
struct PACKED_OBJECT {
	unsigned char bytes[ROOM];
	int length;
};

static void put_int(PACKED_OBJECT * o, int v) {
	o->bytes[o->length++] = (unsigned char)((v >> 24) & 0xFF);
	o->bytes[o->length++] = (unsigned char)((v >> 16) & 0xFF);
	o->bytes[o->length++] = (unsigned char)((v >> 8) & 0xFF);
	o->bytes[o->length++] = (unsigned char)(v & 0xFF);
}

static void put_bytes(PACKED_OBJECT * o, const void * data, int len) {
	put_int(o, len);
	memcpy(o->bytes + o->length, data, len);
	o->length += len;
}

/* a length-prefixed string the way the loader reads it (data_string_asciiz):
 * big-endian length with the NUL counted, then the bytes - written straight
 * into the relocation records, where it has no section of its own */
static int put_wire_str(unsigned char * dst, const char * s) {
	int len = (int)strlen(s) + 1;

	dst[0] = (unsigned char)((len >> 24) & 0xFF);
	dst[1] = (unsigned char)((len >> 16) & 0xFF);
	dst[2] = (unsigned char)((len >> 8) & 0xFF);
	dst[3] = (unsigned char)(len & 0xFF);
	memcpy(dst + 4, s, len);
	return 4 + len;
}

/* what src/boff.cpp reads off the wire as OBJ_RELOC: 16 bytes, native */
#pragma pack(push, 1)
struct WIRE_RELOC {
	int   section;
	short type;
	short symbol;
	int   offset;
	int   offset_in_section;
};
#pragma pack(pop)

/* src/boff.cpp's numbers */
#define X_SYMBOL_TEXT       1026
#define X_SYMBOL_DYNAMICF   1027
#define X_SYMBOL_END        1028
#define X_SYMBOL_PDATA      1030
#define X_SYMBOL_BSS        1031

#define RDATA_LEN 8
#define DATA_LEN  4
#define PDATA_LEN 12
#define BSS_LEN   32

static RESIDENT_OBJECT load_object(const PACKED_OBJECT * o) {
	RESIDENT_OBJECT obj;

	/* every profile setting at zero: VirtualAlloc, no block reuse, the default permissions */
	settings_bake_empty();
	memset(&obj, 0, sizeof(obj));
	g_test_post_error = 0;
	if (!command_inline_execute_object_parsed((char *)o->bytes, o->length, 0, (char *)&obj, (int)sizeof(obj), 3)) {
		/* say what the loader posted, if it posted anything: 0x4c an import it
		 * could not resolve, 0x4d a relocation that does not fit, 0x4e no slot
		 * or thunk for an import */
		char msg[96];
		snprintf(msg, sizeof(msg), "CHECK failed: the load returned FALSE (post_error=%#x)", g_test_post_error);
		throw TestFailure(std::string(msg) + "  [" __FILE__ "]");
	}
	CHECK(g_test_post_error != 0x4d);
	CHECK(obj.entry == (void *)obj.base);
	CHECK(obj.total > 0);
	return obj;
}

static int dword_at(const RESIDENT_OBJECT * obj, int off) {
	int v;
	memcpy(&v, obj->base + off, 4);
	return v;
}

#if defined(_M_X64) || defined(__x86_64__)

#define X_RELOC64_ADDR32NB  3
#define X_RELOC64_REL32     4
#define X_RELOC64_REL32_1   5
#define X_RELOC64_REL32_4   8

/* .text, 24 bytes - the instructions the MinGW-built objects carry:
 *   +00  8B 05 dxxxxxxx              mov  eax, [rip+d]           field @+2
 *   +06  83 3D dxxxxxxx 7F           cmp  dword [rip+d], 7Fh     field @+8,  an immediate follows
 *   +0D  C7 05 dxxxxxxx 78 56 00 00  mov  dword [rip+d], 5678h   field @+15, an immediate follows
 *   +17  C3                         ret
 * The three fields point at .bss+8, .bss+12 and .bss+16; .pdata's first RVA
 * (ADDR32NB) at .bss+8 too. */
static const unsigned char TEXT[24] = {
	0x8B, 0x05, 0, 0, 0, 0,
	0x83, 0x3D, 0, 0, 0, 0, 0x7F,
	0xC7, 0x05, 0, 0, 0, 0, 0x78, 0x56, 0x00, 0x00,
	0xC3
};

/* where the loader puts the parts of this object (its layout: .data starts
 * on the page after .rdata and the 256-byte thunk area, .bss on the page
 * after .pdata) */
#define OFF_RDATA ((int)sizeof(TEXT))
#define OFF_DATA  (((OFF_RDATA + RDATA_LEN + 256 + 0xFFF) & ~0xFFF))
#define OFF_XDATA (OFF_DATA + DATA_LEN)
#define OFF_PDATA (OFF_XDATA)
#define OFF_BSS   (((OFF_PDATA + PDATA_LEN + 0xFFF) & ~0xFFF))
#define TOTAL     (OFF_BSS + BSS_LEN)

/* msvc_form 0: GCC and clang - the displacement field holds a negative
 * addend where an immediate follows, the type stays REL32.
 * msvc_form 1: MSVC - zero addends, the following bytes in the type. */
static int build(PACKED_OBJECT * o, int msvc_form) {
	WIRE_RELOC rec[5];
	unsigned char pdata[PDATA_LEN];
	const int neg4 = -4, neg1 = -1, zero = 0;

	memset(o, 0, sizeof(*o));
	o->length = 0;
	put_int(o, BSS_LEN);
	put_bytes(o, TEXT, (int)sizeof(TEXT));
	put_bytes(o, "RDATAR00", RDATA_LEN);
	put_bytes(o, "DATA", DATA_LEN);
	put_bytes(o, "", 0);
	memset(pdata, 0, sizeof(pdata));
	memcpy(pdata, msvc_form ? (const void *)&zero : (const void *)&neg4, 4);
	put_bytes(o, pdata, PDATA_LEN);

	/* [bssSize][len] then .text: the addends sit in the fields themselves */
	memcpy(o->bytes + 4 + 4 + 8, msvc_form ? (const void *)&zero : (const void *)&neg1, 4);
	memcpy(o->bytes + 4 + 4 + 15, msvc_form ? (const void *)&zero : (const void *)&neg4, 4);

	memset(rec, 0, sizeof(rec));
	rec[0].section = X_SYMBOL_TEXT;
	rec[0].type    = X_RELOC64_REL32;
	rec[0].symbol  = X_SYMBOL_BSS;
	rec[0].offset  = 2;
	rec[0].offset_in_section = 8;

	rec[1].section = X_SYMBOL_TEXT;
	rec[1].type    = msvc_form ? X_RELOC64_REL32_1 : X_RELOC64_REL32;
	rec[1].symbol  = X_SYMBOL_BSS;
	rec[1].offset  = 8;
	rec[1].offset_in_section = 12;

	rec[2].section = X_SYMBOL_TEXT;
	rec[2].type    = msvc_form ? X_RELOC64_REL32_4 : X_RELOC64_REL32;
	rec[2].symbol  = X_SYMBOL_BSS;
	rec[2].offset  = 15;
	rec[2].offset_in_section = 16;

	rec[3].section = X_SYMBOL_PDATA;
	rec[3].type    = X_RELOC64_ADDR32NB;
	rec[3].symbol  = X_SYMBOL_BSS;
	rec[3].offset  = 0;
	rec[3].offset_in_section = msvc_form ? 8 : 12;   /* + the addend: .bss+8 either way */

	rec[4].symbol = X_SYMBOL_END;
	put_bytes(o, rec, (int)sizeof(rec));
	return o->length;
}

static RESIDENT_OBJECT load(int msvc_form) {
	PACKED_OBJECT o;
	int n = build(&o, msvc_form);
	RESIDENT_OBJECT obj = load_object(&o);
	(void)n;

	CHECK(obj.text == (int)sizeof(TEXT));
	CHECK(obj.total == TOTAL);
	return obj;
}

TEST(loader_takes_negative_rel32_addends) {
	RESIDENT_OBJECT obj = load(0);

	/* target - RIP at the end of the instruction */
	CHECK(dword_at(&obj, 2) == OFF_BSS + 8 - 6);
	CHECK(dword_at(&obj, 8) == OFF_BSS + 12 - 13);
	CHECK(dword_at(&obj, 15) == OFF_BSS + 16 - 23);
	CHECK(dword_at(&obj, OFF_PDATA) == OFF_BSS + 8);

	/* the immediates that follow the two displacement fields are not part of the relocation */
	CHECK((unsigned char)obj.base[12] == 0x7F);
	CHECK((unsigned char)obj.base[19] == 0x78 && (unsigned char)obj.base[20] == 0x56);
	CHECK((unsigned char)obj.base[21] == 0x00 && (unsigned char)obj.base[22] == 0x00);
	CHECK((unsigned char)obj.base[23] == 0xC3);
}

TEST(loader_rel32_types_patch_the_same_bytes) {
	RESIDENT_OBJECT obj = load(1);

	CHECK(dword_at(&obj, 2) == OFF_BSS + 8 - 6);
	CHECK(dword_at(&obj, 8) == OFF_BSS + 12 - 13);
	CHECK(dword_at(&obj, 15) == OFF_BSS + 16 - 23);
	CHECK(dword_at(&obj, OFF_PDATA) == OFF_BSS + 8);
	CHECK((unsigned char)obj.base[12] == 0x7F);
	CHECK((unsigned char)obj.base[23] == 0xC3);
}

#endif

/* ---- the direct-call thunk, on whichever architecture built this ---- */

/* the relative relocation type of this build: REL32_0 on x64, REL32 on x86 */
#if defined(_M_X64) || defined(__x86_64__)
#define X_RELOC_REL32_HERE 4
#else
#define X_RELOC_REL32_HERE 20
#endif

/* .text, 6 bytes: call rel32 (the displacement field at +1), ret */
static const unsigned char TEXT_CALL[6] = { 0xE8, 0, 0, 0, 0, 0xC3 };

TEST(loader_direct_call_thunk_jumps_to_the_function) {
	PACKED_OBJECT o;
	RESIDENT_OBJECT obj;
	WIRE_RELOC rec[2];
	unsigned char rel[128];
	int n;
	unsigned char pdata[PDATA_LEN];
	unsigned char * thunk;
	HMODULE msvcrt;
	void * want;
	const int thunk_off = (int)sizeof(TEXT_CALL) + RDATA_LEN;

	/* one import called directly: the record carries the relative type at the
	 * call's displacement field, and the two strings follow it - all of it is
	 * one relocation blob (the first form of this object gave the strings and
	 * the end record length prefixes of their own: the loader read 16 bytes of
	 * records and "msvcrt" came out empty) */
	memset(&o, 0, sizeof(o));
	o.length = 0;
	put_int(&o, BSS_LEN);
	put_bytes(&o, TEXT_CALL, (int)sizeof(TEXT_CALL));
	put_bytes(&o, "RDATAR00", RDATA_LEN);
	put_bytes(&o, "DATA", DATA_LEN);
	put_bytes(&o, "", 0);
	memset(pdata, 0, sizeof(pdata));
	put_bytes(&o, pdata, PDATA_LEN);

	memset(rec, 0, sizeof(rec));
	rec[0].section = X_SYMBOL_TEXT;
	rec[0].type    = X_RELOC_REL32_HERE;
	rec[0].symbol  = X_SYMBOL_DYNAMICF;
	rec[0].offset  = 1;
	rec[1].symbol  = X_SYMBOL_END;
	memset(rel, 0, sizeof(rel));
	n = 0;
	memcpy(rel + n, &rec[0], sizeof(rec[0]));
	n += (int)sizeof(rec[0]);
	n += put_wire_str(rel + n, "msvcrt");
	n += put_wire_str(rel + n, "memset");
	memcpy(rel + n, &rec[1], sizeof(rec[1]));
	n += (int)sizeof(rec[1]);
	put_bytes(&o, rel, n);

	obj = load_object(&o);
	CHECK(obj.text == (int)sizeof(TEXT_CALL));

	/* the call goes to the thunk behind .rdata */
	CHECK(dword_at(&obj, 1) == thunk_off - 5);

	/* the thunk is the jump to msvcrt!memset in this build's own encoding */
	msvcrt = LoadLibraryA("msvcrt");
	CHECK(msvcrt != NULL);
	want = (void *)GetProcAddress(msvcrt, "memset");
	CHECK(want != NULL);
	thunk = (unsigned char *)(obj.base + thunk_off);
	CHECK(thunk[0] == 0xFF && thunk[1] == 0x25);
#if defined(_M_X64) || defined(__x86_64__)
	/* jmp qword ptr [rip+0]: nothing between, then the address */
	CHECK(thunk[2] == 0 && thunk[3] == 0 && thunk[4] == 0 && thunk[5] == 0);
	CHECK(memcmp(thunk + 6, &want, sizeof(void *)) == 0);
#else
	{
		/* jmp dword ptr [imm32]: the imm32 is the thunk's own address + 6, where the pointer is */
		DWORD self = (DWORD)(ULONG_PTR)(thunk + 6);
		CHECK(memcmp(thunk + 2, &self, 4) == 0);
		CHECK(memcmp(thunk + 6, &want, sizeof(void *)) == 0);
	}
#endif

	/* and called through, it is memset */
	{
		typedef void * (*memset_fn)(void *, int, size_t);
		char buf[20];
		memset(buf, 0, sizeof(buf));
		CHECK(((memset_fn)(void *)thunk)(buf + 1, 0x41, 16) == buf + 1);
		CHECK(buf[0] == 0 && buf[1] == 0x41 && buf[16] == 0x41 && buf[17] == 0);
	}
}
