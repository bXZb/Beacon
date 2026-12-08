/* shells/host.c - for the self-test only, never shipped: loads a shell DLL and
 * calls one of its entries, and ends with what the entry returned.
 *
 * rundll32.exe is what an operator runs the DLL with, and what the live test
 * runs it with; it does not tell what the entry returned: on Windows 10
 * (19044) it ends with 0 whatever StartW gives back (the self-test of
 * 2026-12-08 saw 0 for a stage's sum and 0 for a refused record alike). So the
 * self-test calls the entry through this one, the same two arguments' worth.
 *
 *   shlhost.exe <dll> [entry]      entry is StartW when not named
 *
 * 0xE020 no DLL was named, 0xE021 it did not load, 0xE022 it has no such
 * entry; anything else is the entry's return value.
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>

typedef DWORD (WINAPI *SHL_HOST_ENTRY)(HWND window, HINSTANCE instance, LPSTR command, int show);

int main(int argc, char **argv)
{
    HMODULE module;
    SHL_HOST_ENTRY entry;

    if (argc < 2)
        return 0xE020;
    module = LoadLibraryA(argv[1]);
    if (module == NULL)
        return 0xE021;
    entry = (SHL_HOST_ENTRY)GetProcAddress(module, argc > 2 ? argv[2] : "StartW");
    if (entry == NULL)
        return 0xE022;
    return (int)entry(NULL, NULL, "", 0);
}
