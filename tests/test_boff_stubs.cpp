/* src/boff.cpp is part of the host test link since 2026-12-12 (the loader
 * itself is run by tests/test_boff_loader.cpp). The rest of the Beacon it
 * calls into is not: fork&run, tokens, downloads, crash triage and the
 * BeaconGate switches. Nothing here does anything - the loader test loads a
 * resident object and reads the bytes it patched; no BOF code runs. */
#include <Windows.h>
#include "beacon.h"
#include "commands.h"
#include "inject.h"
#include "gargleint.h"
#include "beacon_gate.h"

extern "C" void __cdecl crashdiag_arm(void) {}
extern "C" void __cdecl crashdiag_disarm(void) {}
extern "C" void __cdecl crashdiag_note_bof(void * p) { (void)p; }
extern "C" void __cdecl crashdiag_note_args(void * p, int len) { (void)p; (void)len; }

void inject_process_logic(PROCESS_INFORMATION * pi, HANDLE hProcess, DWORD pid, char * buffer, int length, int offset, void * parameter, int plen) {
	(void)pi; (void)hProcess; (void)pid; (void)buffer; (void)length; (void)offset; (void)parameter; (void)plen;
}
void cleanupProcess(PROCESS_INFORMATION * pi) { (void)pi; }
BOOL spawn_patsy(BOOL x86, BOOL ignoreToken, STARTUPINFO * si, PROCESS_INFORMATION * pi) {
	(void)x86; (void)ignoreToken; (void)si; (void)pi;
	return FALSE;
}
void spawn_populate(BOOL x86, char * cmdbuff) { (void)x86; (void)cmdbuff; }
BOOL use_token(HANDLE token, char * name, DWORD nlen) { (void)token; (void)name; (void)nlen; return FALSE; }
BOOL toWideChar(char * src, wchar_t * dst, int max) { (void)src; (void)dst; (void)max; return FALSE; }
BOOL is_admin() { return FALSE; }
DWORD gargle_own_sections(GARGLEP * gp, void * xbegin, void * xend) { (void)gp; (void)xbegin; (void)xend; return 0; }
void command_rev2self() {}
BOOL beacon_download_buffer(const char * filename, const char * buffer, unsigned int length) {
	(void)filename; (void)buffer; (void)length;
	return FALSE;
}
void BeaconDisableBeaconGate(void) {}
void BeaconEnableBeaconGate(void) {}
void BeaconDisableBeaconGateMasking(void) {}
void BeaconEnableBeaconGateMasking(void) {}
