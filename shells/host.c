/* shells/host.c - for the self-test only, never shipped: loads a shell DLL and
 * calls one of its entries, and ends with what the entry returned.
 *
 * rundll32.exe is what an operator runs the DLL with, and what the live test
 * runs it with; it does not tell what the entry returned: on Windows 10
 * (19044) it ends with 0 whatever StartW gives back (the self-test of
 * 2026-12-08 saw 0 for a stage's sum and 0 for a refused record alike). So the
 * self-test calls the entry through this one.
 *
 * Each entry is called with its own prototype, as the program that calls it
 * does: StartW takes four arguments (rundll32), the other three none or
 * pointers (regsvr32, COM). On x86 a __stdcall callee removes its own
 * arguments, so StartW's four called into DllRegisterServer left the stack
 * sixteen bytes off in the first build of this file (run 48238309182: the x86
 * leg's self-test died with 0xC0000005 on both of them; x64 passes its
 * arguments in registers and never saw it).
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

typedef DWORD (WINAPI *SHL_START)(HWND window, HINSTANCE instance, LPWSTR command, int show);
typedef HRESULT (WINAPI *SHL_VOID)(void);
typedef HRESULT (WINAPI *SHL_CLASS)(REFCLSID clsid, REFIID iid, LPVOID *out);

static int same(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

int main(int argc, char **argv)
{
    HMODULE module;
    FARPROC entry;
    const char *name;

    if (argc < 2)
        return 0xE020;
    module = LoadLibraryA(argv[1]);
    if (module == NULL)
        return 0xE021;
    name = argc > 2 ? argv[2] : "StartW";
    entry = GetProcAddress(module, name);
    if (entry == NULL)
        return 0xE022;
    if (same(name, "StartW"))
        return (int)((SHL_START)entry)(NULL, NULL, L"", 0);
    if (same(name, "DllGetClassObject"))
        return (int)((SHL_CLASS)entry)(NULL, NULL, NULL);
    return (int)((SHL_VOID)entry)();
}
