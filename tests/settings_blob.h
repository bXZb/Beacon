/* tests/settings_blob.h - a config block the way the team server writes it,
 * for the host-side tests: the TLV table, zero filler, a seed in the last 8
 * bytes of the 6144, and the key stream over everything before them
 * (beacon/ConfigBlock.java). The beacon's settings_init takes it off again
 * (settings.cpp, settings_unstream). Reference: _re/cfg_stream.py.
 *
 *   settings_bake(tlv, len)   that block into myargs, then settings_init(NULL)
 *   settings_bake_empty()     the same with no entry at all
 *
 * The seed is a fixed one here: a test wants the same block every time, and
 * which seed a payload gets is nothing the beacon checks. The filler is zero
 * where the team server's is random; nothing reads past the terminator.
 * The caller includes beacon.h (settings_init) before this. */
#pragma once
#include <string.h>
#include "../src/lit.h"   /* XLIT_MUL / XLIT_ADD: the key stream's step */

extern char myargs[];

#define SETTINGS_BLOB_SIZE  6144   /* settings.cpp: SETTINGS_BLOB_SIZE */
#define SETTINGS_PATCH_SIZE 8192   /* settings.cpp: PATCH_SIZE */
#define SETTINGS_SEED_SIZE  8

static void settings_bake(const unsigned char * tlv, int len) {
	unsigned char * block = (unsigned char *)myargs;
	unsigned long long h = 0x0123456789ABCDEFULL;
	int i;
	memset(block, 0, SETTINGS_PATCH_SIZE);
	memcpy(block, tlv, len);
	memcpy(block + SETTINGS_BLOB_SIZE - SETTINGS_SEED_SIZE, &h, SETTINGS_SEED_SIZE);
	for (i = 0; i < SETTINGS_BLOB_SIZE - SETTINGS_SEED_SIZE; i++) {
		h = h * XLIT_MUL + XLIT_ADD;
		block[i] = (unsigned char)(block[i] ^ (unsigned char)(h >> 56));
	}
	settings_init(NULL);
}

static void settings_bake_empty(void) {
	settings_bake((const unsigned char *)"", 0);
}
