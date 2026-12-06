/* selfimage.h - the NT headers of an image of this build's architecture, from
 * its base.
 *
 * Not through the MZ / PE signatures: a profile may replace both
 * (.stage.magic_mz_x64 / magic_pe - "MZAR" and "PE" are what default.profile
 * ships with, and BeaconRDLL teaches the stock loader's compares the new
 * values), and our loader looks for neither. Checked instead is what a
 * profile cannot change: e_lfanew, the optional header's size and magic, the
 * section count.
 *
 * Every place that walks our own header goes through here. Until 2026-12-06
 * each began with "is it MZ" (register_exception_tables, the sleep mask's
 * section table, beacon_info_fill, binfo's section list), so a magic_mz that
 * does not start with MZ made the beacon skip its unwind table and mask
 * nothing - and nothing said so (raw-first step 3, stageopts_live).
 *
 * NULL when the bytes are not an image of this build. The read of the NT
 * headers stays inside the first page: e_lfanew is bounded to 0x1000, which
 * every image has committed for its headers (and .stage.rich_header moves
 * e_lfanew by as much as the DOS area has room for, past 0x400 for a long
 * one). */
#pragma once
#include <Windows.h>

static __forceinline IMAGE_NT_HEADERS * self_nt_headers(const void * image) {
	const unsigned char * base = (const unsigned char *)image;
	unsigned long lfanew;
	IMAGE_NT_HEADERS * nth;

	if (base == NULL)
		return NULL;
	lfanew = *(const unsigned long *)(base + 0x3C);
	if (lfanew < 0x40 || lfanew > 0x1000 - sizeof(IMAGE_NT_HEADERS))
		return NULL;
	nth = (IMAGE_NT_HEADERS *)(base + lfanew);
#if defined(_M_X64)
	if (nth->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		return NULL;
#else
	if (nth->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
		return NULL;
#endif
	if (nth->FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER))
		return NULL;
	if (nth->FileHeader.NumberOfSections == 0 || nth->FileHeader.NumberOfSections > 96)
		return NULL;
	return nth;
}
