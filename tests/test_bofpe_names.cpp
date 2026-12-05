/* test_bofpe_names.cpp - the names a BOF-PE imports from beacon.dll.
 *
 * src/bofpe_names.h carries them as hashes, so a typo there is a name that
 * never resolves and no compiler says so. This is where it is said: the list
 * must be bapi.txt in its order (the array below is copied from the TS's
 * resources/bapi.txt by _re/gen_bofpe_test.py - regenerate it when that file
 * changes), every name must resolve to the slot its line gives it, and
 * nothing else may resolve. */
#include "test_harness.h"
#include <string.h>
#include <stdint.h>
#include "../src/bofpe_names.h"

static const char * bapi[] = {
	"LoadLibraryA",
	"FreeLibrary",
	"GetProcAddress",
	"GetModuleHandleA",
	"BeaconDataParse",
	"BeaconDataPtr",
	"BeaconDataInt",
	"BeaconDataShort",
	"BeaconDataLength",
	"BeaconDataExtract",
	"BeaconFormatAlloc",
	"BeaconFormatReset",
	"BeaconFormatAppend",
	"BeaconFormatPrintf",
	"BeaconFormatToString",
	"BeaconFormatFree",
	"BeaconFormatInt",
	"BeaconOutput",
	"BeaconPrintf",
	"BeaconErrorD",
	"BeaconErrorDD",
	"BeaconErrorNA",
	"BeaconUseToken",
	"BeaconRevertToken",
	"BeaconIsAdmin",
	"BeaconGetSpawnTo",
	"BeaconInjectProcess",
	"BeaconInjectTemporaryProcess",
	"BeaconSpawnTemporaryProcess",
	"BeaconCleanupProcess",
	"toWideChar",
	"BeaconInformation",
	"BeaconAddValue",
	"BeaconGetValue",
	"BeaconRemoveValue",
	"BeaconDataStoreGetItem",
	"BeaconDataStoreProtectItem",
	"BeaconDataStoreUnprotectItem",
	"BeaconDataStoreMaxEntries",
	"BeaconGetCustomUserData",
	"BeaconDownload",
	"BeaconGetSyscallInformation",
	"BeaconReadProcessMemory",
	"BeaconVirtualAlloc",
	"BeaconVirtualAllocEx",
	"BeaconVirtualProtect",
	"BeaconVirtualProtectEx",
	"BeaconVirtualFree",
	"BeaconGetThreadContext",
	"BeaconSetThreadContext",
	"BeaconResumeThread",
	"BeaconOpenProcess",
	"BeaconOpenThread",
	"BeaconCloseHandle",
	"BeaconUnmapViewOfFile",
	"BeaconVirtualQuery",
	"BeaconDuplicateHandle",
	"BeaconWriteProcessMemory",
	"BeaconDisableBeaconGate",
	"BeaconEnableBeaconGate",
	"BeaconDisableBeaconGateMasking",
	"BeaconEnableBeaconGateMasking",
};

static void expect_name(size_t i, const char * got, const char * want) {
	if (strcmp(got, want) != 0)
		throw TestFailure("name " + std::to_string(i) + " is " + got + ", bapi.txt says " + want);
}

/* slots are filled with values nothing else in the table holds, so a name
 * that resolves to the wrong slot is seen by the value, not only the address */
static void fill(void ** slots) {
	for (size_t i = 0; i < 64; i++)
		slots[i] = (void *)(uintptr_t)(0x1000 + i * 0x10);
}

static void expect_slot(void ** slots, size_t i, const char * name) {
	void ** field = bofpe_resolve(slots, name);
	if (field == NULL)
		throw TestFailure(std::string(name) + " does not resolve");
	if (field != &slots[i] || *field != (void *)(uintptr_t)(0x1000 + i * 0x10))
		throw TestFailure(std::string(name) + " resolved to slot " + std::to_string(field - slots) + ", bapi.txt line " + std::to_string(i + 1));
}

static void expect_nothing(void ** slots, const char * name) {
	if (bofpe_resolve(slots, name) != NULL)
		throw TestFailure(std::string(name) + " resolved");
}

TEST(bofpe_names_are_bapi_txt_in_order) {
#define BOFPE_NAME(tok) #tok,
	static const char * names[] = { BOFPE_API_NAMES(BOFPE_NAME) };
#undef BOFPE_NAME
	CHECK(BOFPE_COUNT == 62u);
	CHECK(sizeof(names) / sizeof(names[0]) == sizeof(bapi) / sizeof(bapi[0]));
	for (size_t i = 0; i < BOFPE_COUNT; i++)
		expect_name(i, names[i], bapi[i]);
}

TEST(bofpe_every_name_resolves_to_its_slot) {
	void * slots[64];
	fill(slots);
	for (size_t i = 0; i < 62u; i++)
		expect_slot(slots, i, bapi[i]);
}

TEST(bofpe_names_are_distinct) {
	for (size_t i = 0; i < BOFPE_COUNT; i++)
		for (size_t j = i + 1; j < BOFPE_COUNT; j++)
			CHECK(bofpe_hashes[i] != bofpe_hashes[j]);
}

TEST(bofpe_what_is_not_a_name_does_not_resolve) {
	void * slots[64];
	fill(slots);
	expect_nothing(slots, "");
	expect_nothing(slots, "Beacon");
	expect_nothing(slots, "beacon.dll");
	expect_nothing(slots, "beaconprintf");      /* the lookup is exact: case matters */
	expect_nothing(slots, "LoadLibraryW");
	expect_nothing(slots, "GetProcAddress ");
	expect_nothing(slots, "BeaconPrintfx");
	expect_nothing(slots, "XBeaconPrintf");
	expect_nothing(slots, "BeaconGate");
	/* each name with its middle byte changed, two ways */
	for (size_t i = 0; i < 62u; i++) {
		char buf[64];
		size_t n = strlen(bapi[i]);
		memcpy(buf, bapi[i], n + 1);
		buf[n / 2] = (char)(buf[n / 2] ^ 0x20);
		expect_nothing(slots, buf);
		buf[n / 2] = 'Q';
		expect_nothing(slots, buf);
	}
}

TEST(bofpe_the_virtual_dll_name_in_any_case) {
	CHECK(bofpe_is_beacon_dll("beacon.dll"));
	CHECK(bofpe_is_beacon_dll("BEACON.DLL"));
	CHECK(bofpe_is_beacon_dll("Beacon.Dll"));
	CHECK(bofpe_is_beacon_dll("bEaCoN.DlL"));
	CHECK(!bofpe_is_beacon_dll(""));
	CHECK(!bofpe_is_beacon_dll("beacon"));
	CHECK(!bofpe_is_beacon_dll("beacon.dll.x"));
	CHECK(!bofpe_is_beacon_dll("x beacon.dll"));
	CHECK(!bofpe_is_beacon_dll("kernel32.dll"));
	CHECK(!bofpe_is_beacon_dll("beacon.dlll"));
	CHECK(!bofpe_is_beacon_dll("beacon.dl"));
	CHECK(!bofpe_is_beacon_dll("ntdll.dll"));
	/* the names and the DLL share one salt: a name is not the DLL */
	CHECK(!bofpe_is_beacon_dll("BeaconPrintf"));
}

TEST(bofpe_the_salt_is_the_build_stamp) {
	/* the constants in a payload depend on which build it came from: CI
	 * writes its run into buildstamp.h, a local build carries "bstamp:dev" */
	CHECK(BOFPE_SALT == bofpe_fnv(BUILDSTAMP_STRING, BOFPE_BASIS));
	CHECK(BOFPE_SALT != BOFPE_BASIS);
	CHECK(BOFPE_HASH("BeaconPrintf") != bofpe_fnv("BeaconPrintf", BOFPE_BASIS));
}
