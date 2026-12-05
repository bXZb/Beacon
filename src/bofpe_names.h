/* bofpe_names.h - the names a BOF-PE imports from the virtual beacon.dll.
 *
 * A BOF-PE is a linked PE: its import directory names the functions it wants
 * from "beacon.dll", so the beacon has to match names (a COFF BOF needs
 * nothing of the kind - the TS turns its Beacon API imports into slot indexes
 * before they leave the client). The names are still the contract, but they
 * do not have to be in the image: each is a 64-bit FNV-1a salted with the
 * build stamp, and a lookup hashes what the PE asks for and compares. The
 * salt changes with every CI run, so no two builds carry the same constants.
 *
 * The list is in the order of bapi.txt / BOFF_FUNCTIONS: name i is slot i.
 * src/boff.cpp pins that order to the struct at compile time, and
 * tests/test_bofpe_names.cpp checks it against the file. */
#pragma once
#include <stddef.h>
#include "buildstamp.h"

#define BOFPE_API_NAMES(X) \
	X(LoadLibraryA) \
	X(FreeLibrary) \
	X(GetProcAddress) \
	X(GetModuleHandleA) \
	X(BeaconDataParse) \
	X(BeaconDataPtr) \
	X(BeaconDataInt) \
	X(BeaconDataShort) \
	X(BeaconDataLength) \
	X(BeaconDataExtract) \
	X(BeaconFormatAlloc) \
	X(BeaconFormatReset) \
	X(BeaconFormatAppend) \
	X(BeaconFormatPrintf) \
	X(BeaconFormatToString) \
	X(BeaconFormatFree) \
	X(BeaconFormatInt) \
	X(BeaconOutput) \
	X(BeaconPrintf) \
	X(BeaconErrorD) \
	X(BeaconErrorDD) \
	X(BeaconErrorNA) \
	X(BeaconUseToken) \
	X(BeaconRevertToken) \
	X(BeaconIsAdmin) \
	X(BeaconGetSpawnTo) \
	X(BeaconInjectProcess) \
	X(BeaconInjectTemporaryProcess) \
	X(BeaconSpawnTemporaryProcess) \
	X(BeaconCleanupProcess) \
	X(toWideChar) \
	X(BeaconInformation) \
	X(BeaconAddValue) \
	X(BeaconGetValue) \
	X(BeaconRemoveValue) \
	X(BeaconDataStoreGetItem) \
	X(BeaconDataStoreProtectItem) \
	X(BeaconDataStoreUnprotectItem) \
	X(BeaconDataStoreMaxEntries) \
	X(BeaconGetCustomUserData) \
	X(BeaconDownload) \
	X(BeaconGetSyscallInformation) \
	X(BeaconReadProcessMemory) \
	X(BeaconVirtualAlloc) \
	X(BeaconVirtualAllocEx) \
	X(BeaconVirtualProtect) \
	X(BeaconVirtualProtectEx) \
	X(BeaconVirtualFree) \
	X(BeaconGetThreadContext) \
	X(BeaconSetThreadContext) \
	X(BeaconResumeThread) \
	X(BeaconOpenProcess) \
	X(BeaconOpenThread) \
	X(BeaconCloseHandle) \
	X(BeaconUnmapViewOfFile) \
	X(BeaconVirtualQuery) \
	X(BeaconDuplicateHandle) \
	X(BeaconWriteProcessMemory) \
	X(BeaconDisableBeaconGate) \
	X(BeaconEnableBeaconGate) \
	X(BeaconDisableBeaconGateMasking) \
	X(BeaconEnableBeaconGateMasking)

/* FNV-1a 64. h is the running hash: pass the basis to start, anything else
 * to continue. Usable at compile time and at run time. */
static constexpr unsigned long long bofpe_fnv(const char * s, unsigned long long h) {
	while (*s) {
		h ^= (unsigned char)*s++;
		h *= 0x100000001b3ULL;
	}
	return h;
}

/* the same over ASCII-lowercased text: what _stricmp compared before */
static constexpr unsigned long long bofpe_ifnv(const char * s, unsigned long long h) {
	while (*s) {
		char c = *s++;
		h ^= (unsigned char)((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
		h *= 0x100000001b3ULL;
	}
	return h;
}

#define BOFPE_BASIS 0xcbf29ce484222325ULL
static constexpr unsigned long long BOFPE_SALT = bofpe_fnv(BUILDSTAMP_STRING, BOFPE_BASIS);
#define BOFPE_HASH(name) bofpe_fnv(name, BOFPE_SALT)

#define BOFPE_HASH_OF(tok) { BOFPE_HASH(#tok) },
static constexpr unsigned long long bofpe_hashes[] = { BOFPE_API_NAMES(BOFPE_HASH_OF) };
#undef BOFPE_HASH_OF
#define BOFPE_COUNT (sizeof(bofpe_hashes) / sizeof(bofpe_hashes[0]))

static constexpr bool bofpe_hashes_are_distinct() {
	for (size_t i = 0; i < BOFPE_COUNT; i++) {
		for (size_t j = i + 1; j < BOFPE_COUNT; j++) {
			if (bofpe_hashes[i] == bofpe_hashes[j])
				return false;
		}
	}
	return true;
}
/* two names that hash alike could never be told apart */
static_assert(bofpe_hashes_are_distinct(), "bofpe_hashes: two names hash alike");

/* the slot (a pointer inside slots) that holds the named function, or NULL.
 * A name that is not on the list is not an error here; the caller reports it. */
static void ** bofpe_resolve(void ** slots, const char * name) {
	unsigned long long hash = bofpe_fnv(name, BOFPE_SALT);
	size_t i;
	for (i = 0; i < BOFPE_COUNT; i++) {
		if (bofpe_hashes[i] == hash)
			return &slots[i];
	}
	return NULL;
}

/* the DLL a BOF-PE imports its Beacon API from - any case, as before. The
 * hash is a constant of its own: written inside the return expression it is
 * a call that takes a string literal, and the compiler puts that literal in
 * the image even where it folds the call (the x64 sleeve of 90bb776 still
 * carried "beacon.dll" next to the hash table). */
static constexpr unsigned long long BOFPE_DLL_HASH = BOFPE_HASH("beacon.dll");

static bool bofpe_is_beacon_dll(const char * dllName) {
	return bofpe_ifnv(dllName, BOFPE_SALT) == BOFPE_DLL_HASH;
}
static_assert(bofpe_ifnv("BEACON.DLL", BOFPE_SALT) == BOFPE_DLL_HASH, "bofpe_ifnv: the fold does not reach the hash");
static_assert(bofpe_ifnv("Beacon.Dll", BOFPE_SALT) == BOFPE_DLL_HASH, "bofpe_ifnv: the fold does not reach the hash");
