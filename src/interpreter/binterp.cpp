/* ---------------------------------------------------------------------------
 * 4.13 Beacon Interpreter (tier-3 item 12).
 *
 * Official contract (4.13 "Lost In Translation" + the upstream repo
 * Cobalt-Strike/beacon-interpreter, its skills document): C scripts run in
 * a VM baked into the beacon; no implicit main() (top-level statements are
 * the entry), packed BOF-style arguments arrive through the runtime globals
 * __argc (packed byte length) and __argv (pointer to the packed buffer),
 * native APIs are declared with BOF DFR signatures `LIB$Func: conv ret
 * (args);`, output goes back through the Beacon output APIs.
 *
 * Our shape (documented divergences, see docs/TIER3-BATTLE.md):
 *   - the VM is vendored picoc v2.3.2 (BSD) compiled into the beacon; the
 *     team server ships the (rewritten) script source, not bytecode -
 *     official compiles to bytecode on the TS side.
 *   - DFR declaration lines are extracted on the TS side and every
 *     LIB$Func call site is rewritten to dfr_slot_<n>; the beacon binds
 *     each slot with a picoc prototype generated from the declared
 *     signature (fixed arity 0..8 - varargs FFI is rejected by lint).
 *   - supported FFI atoms: void i16 u16 i32 u32 ptr cstr (i64/u64/size_t
 *     are rejected by lint: picoc's integer types are 32-bit wide on this
 *     host ABI). Calling convention is irrelevant on x64 and ignored.
 *   - the beacon.h surface for scripts is BeaconPrint/BeaconOutput/
 *     BeaconArgInt/BeaconArgString + CALLBACK_* constants (the official
 *     variadic BeaconPrintf is not expressible with fixed-arity picoc
 *     prototypes; scripts format with the picoc string library instead).
 *   - x64 only; the x86 build answers with an explicit error task.
 *
 * Task wire (COMMAND_INTERPRETER, little-endian datap):
 *   [int scriptlen][script bytes]
 *   [int dfrn] { [z module][z func][z cc][z ret][z "t1,t2,..."] } *
 *   [int arglen][args blob]
 * ------------------------------------------------------------------------- */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../parse.h"
#include "../beacon.h"
#include "../commands.h"
#include "../track_memory.h"
#include "../lit.h"

extern "C" {
#include "picoc.h"
}

#ifdef _M_X64



#define BI_MAX_DFR    64
#define BI_MAX_ARGS   8
#define BI_VM_STACK   (512 * 1024)      /* single picoc stack+heap block */
#define BI_SCRIPT_MAX (1024 * 1024)     /* 1MB script cap */
#define BI_OBUF_SZ    16384

typedef struct {
	char module[32];
	char func[64];
	int  cc;                 /* 0 = stdcall/omitted, 1 = cdecl (x64: same) */
	char ret[12];
	int  argc;
	char types[BI_MAX_ARGS][12];
} bi_dfr;

static bi_dfr  bi_dfrs[BI_MAX_DFR];
static int     bi_ndfr  = 0;
static char *  bi_argv  = NULL;
static int     bi_argc  = 0;
static void (*bi_cb)(char * buffer, int length, int type) = NULL;

/* ---- output plumbing: PlatformPutc lands here ---- */
static char bi_obuf[BI_OBUF_SZ];
static int  bi_opos = 0;

static void bi_flush(void) {
	if (bi_opos > 0 && bi_cb != NULL)
		bi_cb(bi_obuf, bi_opos, CALLBACK_OUTPUT);
	bi_opos = 0;
}

void bi_putc_raw(char c) {
	bi_obuf[bi_opos++] = c;
	if (bi_opos >= BI_OBUF_SZ - 1)
		bi_flush();
}

void bi_set_output(void (*cb)(char * buffer, int length, int type)) {
	bi_cb = cb;
}

/* what the operator is told when a script does not run as written: the same
 * words as before, not text in the image (lit.h) */
LIT(l_dfr_load_fail, "[-] interpreter: dfr_slot_%d cannot load module '%s' (GLE %lu)\n");
LIT(l_dfr_missing, "[-] interpreter: dfr_slot_%d: %s!%s not found\n");
LIT(l_script_faulted, "[-] interpreter: script faulted (exception 0x%08lx) - run contained\n");
LIT(l_script_exited, "[-] interpreter: script exited early (code %d)\n");

/* ---- DFR slot trampolines: one C function per slot (picoc LibraryFunction
 * entries are plain function pointers, no closure context) ---- */
static void bi_dfr_call(int slot, struct ParseState * Parser, struct Value * ReturnValue,
                        struct Value ** Param, int NumArgs);

#define BI_SLOT(n) \
	static void bi_slot_##n(struct ParseState * P, struct Value * R, struct Value ** A, int N) { \
		bi_dfr_call(n, P, R, A, N); \
	}
BI_SLOT(0)  BI_SLOT(1)  BI_SLOT(2)  BI_SLOT(3)  BI_SLOT(4)  BI_SLOT(5)  BI_SLOT(6)  BI_SLOT(7)
BI_SLOT(8)  BI_SLOT(9)  BI_SLOT(10) BI_SLOT(11) BI_SLOT(12) BI_SLOT(13) BI_SLOT(14) BI_SLOT(15)
BI_SLOT(16) BI_SLOT(17) BI_SLOT(18) BI_SLOT(19) BI_SLOT(20) BI_SLOT(21) BI_SLOT(22) BI_SLOT(23)
BI_SLOT(24) BI_SLOT(25) BI_SLOT(26) BI_SLOT(27) BI_SLOT(28) BI_SLOT(29) BI_SLOT(30) BI_SLOT(31)
BI_SLOT(32) BI_SLOT(33) BI_SLOT(34) BI_SLOT(35) BI_SLOT(36) BI_SLOT(37) BI_SLOT(38) BI_SLOT(39)
BI_SLOT(40) BI_SLOT(41) BI_SLOT(42) BI_SLOT(43) BI_SLOT(44) BI_SLOT(45) BI_SLOT(46) BI_SLOT(47)
BI_SLOT(48) BI_SLOT(49) BI_SLOT(50) BI_SLOT(51) BI_SLOT(52) BI_SLOT(53) BI_SLOT(54) BI_SLOT(55)
BI_SLOT(56) BI_SLOT(57) BI_SLOT(58) BI_SLOT(59) BI_SLOT(60) BI_SLOT(61) BI_SLOT(62) BI_SLOT(63)

static void (*bi_slots[BI_MAX_DFR])(struct ParseState *, struct Value *, struct Value **, int) = {
	bi_slot_0,  bi_slot_1,  bi_slot_2,  bi_slot_3,  bi_slot_4,  bi_slot_5,  bi_slot_6,  bi_slot_7,
	bi_slot_8,  bi_slot_9,  bi_slot_10, bi_slot_11, bi_slot_12, bi_slot_13, bi_slot_14, bi_slot_15,
	bi_slot_16, bi_slot_17, bi_slot_18, bi_slot_19, bi_slot_20, bi_slot_21, bi_slot_22, bi_slot_23,
	bi_slot_24, bi_slot_25, bi_slot_26, bi_slot_27, bi_slot_28, bi_slot_29, bi_slot_30, bi_slot_31,
	bi_slot_32, bi_slot_33, bi_slot_34, bi_slot_35, bi_slot_36, bi_slot_37, bi_slot_38, bi_slot_39,
	bi_slot_40, bi_slot_41, bi_slot_42, bi_slot_43, bi_slot_44, bi_slot_45, bi_slot_46, bi_slot_47,
	bi_slot_48, bi_slot_49, bi_slot_50, bi_slot_51, bi_slot_52, bi_slot_53, bi_slot_54, bi_slot_55,
	bi_slot_56, bi_slot_57, bi_slot_58, bi_slot_59, bi_slot_60, bi_slot_61, bi_slot_62, bi_slot_63
};

/* runtime-built library tables (prototypes generated from the DFR table) */
static struct LibraryFunction bi_dfr_funcs[BI_MAX_DFR + 1];
static char bi_protos[BI_MAX_DFR][256];

/* map an FFI atom to its picoc parameter/return type spelling */
static const char * bi_type_of(const char * atom) {
	if (atom == NULL)
		return "int";
	if (strcmp(atom, "ptr") == 0 || strcmp(atom, "cstr") == 0)
		return "char *";
	return "int"; /* i16/u16/i32/u32 all narrow to picoc int */
}

static void bi_register_dfrs(Picoc * pc) {
	int i, j, n;
	for (i = 0; i < bi_ndfr; i++) {
		char * p = bi_protos[i];
		n = 0;
		if (strcmp(bi_dfrs[i].ret, "void") == 0)
			n += _snprintf(p + n, sizeof(bi_protos[0]) - n - 1, "void dfr_slot_%d(", i);
		else
			n += _snprintf(p + n, sizeof(bi_protos[0]) - n - 1, "%s dfr_slot_%d(",
				bi_type_of(bi_dfrs[i].ret), i);
		for (j = 0; j < bi_dfrs[i].argc; j++) {
			if (j > 0)
				p[n++] = ',';
			n += _snprintf(p + n, sizeof(bi_protos[0]) - n - 1, " %s", bi_type_of(bi_dfrs[i].types[j]));
		}
		if (bi_dfrs[i].argc == 0)
			n += _snprintf(p + n, sizeof(bi_protos[0]) - n - 1, "void)");
		else
			_snprintf(p + n, sizeof(bi_protos[0]) - n - 1, " )");
		strcat(p, ";");

		bi_dfr_funcs[i].Func      = bi_slots[i];
		bi_dfr_funcs[i].Prototype = p;
	}
	bi_dfr_funcs[bi_ndfr].Func = NULL;
	bi_dfr_funcs[bi_ndfr].Prototype = NULL;
	IncludeRegister(pc, "__dfr.h", NULL, &bi_dfr_funcs[0], NULL);
}

/* ---- FFI call bridge: x64 single calling convention, 0..8 args ---- */
static long long bi_val(struct Value * v) {
	if (v == NULL || v->Typ == NULL)
		return 0;
	switch (v->Typ->Base) {
	case TypePointer:
		return (long long)(size_t)v->Val->Pointer;
	case TypeChar:
	case TypeUnsignedChar:
		return v->Val->Character;
	case TypeShort:
	case TypeUnsignedShort:
		return v->Val->ShortInteger;
	case TypeLong:
	case TypeUnsignedLong:
		return v->Val->LongInteger;
	case TypeUnsignedInt:
		return v->Val->UnsignedInteger;
	case TypeEnum:
		return v->Val->Integer;
	case TypeInt:
	default:
		return v->Val->Integer;
	}
}

static void bi_store_ret(struct Value * rv, const char * atom, long long val) {
	if (rv == NULL || rv->Typ == NULL)
		return;
	if (rv->Typ->Base == TypePointer) {
		rv->Val->Pointer = (void *)(size_t)val;
		return;
	}
	rv->Val->Integer = (int)val;
}

typedef long long (WINAPI * bi_fn0)();
typedef long long (WINAPI * bi_fn1)(long long);
typedef long long (WINAPI * bi_fn2)(long long, long long);
typedef long long (WINAPI * bi_fn3)(long long, long long, long long);
typedef long long (WINAPI * bi_fn4)(long long, long long, long long, long long);
typedef long long (WINAPI * bi_fn5)(long long, long long, long long, long long, long long);
typedef long long (WINAPI * bi_fn6)(long long, long long, long long, long long, long long, long long);
typedef long long (WINAPI * bi_fn7)(long long, long long, long long, long long, long long, long long, long long);
typedef long long (WINAPI * bi_fn8)(long long, long long, long long, long long, long long, long long, long long, long long);

static void bi_dfr_call(int slot, struct ParseState * Parser, struct Value * ReturnValue,
                        struct Value ** Param, int NumArgs) {
	bi_dfr * d;
	HMODULE m;
	FARPROC fn;
	long long a[BI_MAX_ARGS];
	long long rv = 0;
	int i;

	(void)Parser;
	if (slot < 0 || slot >= bi_ndfr)
		return;
	d = &bi_dfrs[slot];

	m = GetModuleHandleA(d->module);
	if (m == NULL)
		m = LoadLibraryA(d->module);
	if (m == NULL) {
		if (bi_cb != NULL) {
			char msg[160];
			DWORD gle = GetLastError();   /* the code first: nothing between the failure and it */
			LIT_PUT(f, l_dfr_load_fail);
			_snprintf(msg, sizeof(msg) - 1, f, slot, d->module, (unsigned long)gle);
			bi_cb(msg, (int)strlen(msg), CALLBACK_OUTPUT);
		}
		bi_store_ret(ReturnValue, d->ret, 0);
		return;
	}
	fn = GetProcAddress(m, d->func);
	if (fn == NULL) {
		if (bi_cb != NULL) {
			char msg[180];
			LIT_PUT(f, l_dfr_missing);
			_snprintf(msg, sizeof(msg) - 1, f, slot, d->module, d->func);
			bi_cb(msg, (int)strlen(msg), CALLBACK_OUTPUT);
		}
		bi_store_ret(ReturnValue, d->ret, 0);
		return;
	}

	for (i = 0; i < d->argc && i < NumArgs && i < BI_MAX_ARGS; i++)
		a[i] = bi_val(Param[i]);

	switch (d->argc) {
	case 0: rv = ((bi_fn0)fn)(); break;
	case 1: rv = ((bi_fn1)fn)(a[0]); break;
	case 2: rv = ((bi_fn2)fn)(a[0], a[1]); break;
	case 3: rv = ((bi_fn3)fn)(a[0], a[1], a[2]); break;
	case 4: rv = ((bi_fn4)fn)(a[0], a[1], a[2], a[3]); break;
	case 5: rv = ((bi_fn5)fn)(a[0], a[1], a[2], a[3], a[4]); break;
	case 6: rv = ((bi_fn6)fn)(a[0], a[1], a[2], a[3], a[4], a[5]); break;
	case 7: rv = ((bi_fn7)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]); break;
	default: rv = ((bi_fn8)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]); break;
	}

	bi_store_ret(ReturnValue, d->ret, rv);
}

/* ---- beacon.h library: output + packed-argument helpers ---- */
static void bi_nBeaconPrint(struct ParseState * Parser, struct Value * ReturnValue,
                            struct Value ** Param, int NumArgs) {
	(void)Parser; (void)NumArgs;
	if (bi_cb != NULL && Param[1] != NULL)
		bi_cb((char *)Param[1]->Val->Pointer,
		      (int)strlen((char *)Param[1]->Val->Pointer),
		      (int)bi_val(Param[0]));
	ReturnValue->Val->Integer = 0;
}

static void bi_nBeaconOutput(struct ParseState * Parser, struct Value * ReturnValue,
                             struct Value ** Param, int NumArgs) {
	(void)Parser; (void)NumArgs;
	if (bi_cb != NULL)
		bi_cb((char *)Param[1]->Val->Pointer, (int)bi_val(Param[2]), (int)bi_val(Param[0]));
	ReturnValue->Val->Integer = 0;
}

static void bi_nBeaconArgInt(struct ParseState * Parser, struct Value * ReturnValue,
                             struct Value ** Param, int NumArgs) {
	int off = (int)bi_val(Param[0]);
	int v = 0;
	(void)Parser; (void)NumArgs;
	if (bi_argv != NULL && off >= 0 && off + 4 <= bi_argc)
		memcpy(&v, bi_argv + off, 4);
	ReturnValue->Val->Integer = v;
}

/* BeaconArgString(off, out, max): read a [4B LE len][bytes+NUL] packed
 * string at byte offset `off` of __argv; returns its length or -1 */
static void bi_nBeaconArgString(struct ParseState * Parser, struct Value * ReturnValue,
                                struct Value ** Param, int NumArgs) {
	int off = (int)bi_val(Param[0]);
	char * dst = (char *)Param[1]->Val->Pointer;
	int max = (int)bi_val(Param[2]);
	unsigned int len = 0;
	(void)Parser; (void)NumArgs;
	ReturnValue->Val->Integer = -1;
	if (bi_argv == NULL || off < 0 || off + 4 > bi_argc)
		return;
	memcpy(&len, bi_argv + off, 4);
	if (len == 0 || off + 4 + (int)len > bi_argc || len > (unsigned int)max)
		return;
	memcpy(dst, bi_argv + off + 4, len);
	dst[len - 1] = '\0'; /* packed strings carry their NUL; force it anyway */
	ReturnValue->Val->Integer = (int)len;
}

/* the script-side API, as the C the interpreter parses. The names are the
 * contract with the scripts and the TS; in the image they are not text
 * (lit.h). The interpreter reads them while it parses an include and keeps
 * the pointers until then, so they live in xlit_keep()'s memory. */
LIT(l_proto_print, "int BeaconPrint(int type, char *text);");
LIT(l_proto_output, "int BeaconOutput(int type, char *data, int len);");
LIT(l_proto_argint, "int BeaconArgInt(int offset);");
LIT(l_proto_argstring, "int BeaconArgString(int offset, char *out, int max);");
LIT(l_inc_beacon, "beacon.h");
LIT(l_def_dbgprintf, "int DbgPrintf(char *t) { BeaconPrint(0, t); return 0; }\n");

static struct LibraryFunction bi_beacon_funcs[] = {
	{ bi_nBeaconPrint,     NULL },
	{ bi_nBeaconOutput,    NULL },
	{ bi_nBeaconArgInt,    NULL },
	{ bi_nBeaconArgString, NULL },
	{ NULL, NULL }
};

static const char * bi_beacon_defs =
	"#define CALLBACK_OUTPUT 0\n"
	"#define CALLBACK_ERROR  13\n";

static const char * bi_windows_defs =
	"typedef unsigned long  DWORD;\n"
	"typedef int            BOOL;\n"
	"typedef unsigned char  BYTE;\n"
	"typedef unsigned short WORD;\n"
	"typedef char *         LPSTR;\n"
	"typedef char *         LPCSTR;\n"
	"typedef void *         LPVOID;\n"
	"typedef void *         HANDLE;\n"
	"#define TRUE 1\n"
	"#define FALSE 0\n"
	"#define MAX_PATH 260\n";

/* official 4.13 interpreter bundles msvcrt.h as the CRT surface: scripts do
 * #include <msvcrt.h> and get the CRT. picoc's built-in libc IS the CRT here,
 * so msvcrt.h pulls in the whole built-in set (stdio.h is deliberately not
 * vendored - scripts print through the beacon.h output APIs) */
static void bi_msvcrt_setup(Picoc * pc) {
	IncludeFile(pc, "ctype.h");
	IncludeFile(pc, "errno.h");
	IncludeFile(pc, "math.h");
	IncludeFile(pc, "stdbool.h");
	IncludeFile(pc, "stdlib.h");
	IncludeFile(pc, "string.h");
	IncludeFile(pc, "time.h");
}

extern "C" void bi_library_init(Picoc * pc) {
	bi_beacon_funcs[0].Prototype = xlit_keep(l_proto_print);
	bi_beacon_funcs[1].Prototype = xlit_keep(l_proto_output);
	bi_beacon_funcs[2].Prototype = xlit_keep(l_proto_argint);
	bi_beacon_funcs[3].Prototype = xlit_keep(l_proto_argstring);
	IncludeRegister(pc, xlit_keep(l_inc_beacon), NULL, &bi_beacon_funcs[0], bi_beacon_defs);
	IncludeRegister(pc, "windows.h", NULL, NULL, bi_windows_defs);
	IncludeRegister(pc, "internal.h", NULL, NULL, xlit_keep(l_def_dbgprintf));
	IncludeRegister(pc, "msvcrt.h", &bi_msvcrt_setup, NULL, NULL);
}

/* ---- command entry ---- */
static char * bi_arg_z(datap * parser, char * buf, int max) {
	char * p = data_string_asciiz(parser);
	if (p == NULL)
		return NULL;
	strncpy(buf, p, max - 1);
	buf[max - 1] = '\0';
	return buf;
}

static int bi_split_types(char * csv, bi_dfr * d) {
	char * tok;
	int n = 0;
	tok = strtok(csv, ", \t");
	while (tok != NULL && n < BI_MAX_ARGS) {
		strncpy(d->types[n], tok, sizeof(d->types[0]) - 1);
		d->types[n][sizeof(d->types[0]) - 1] = '\0';
		n++;
		tok = strtok(NULL, ", \t");
	}
	return n;
}

/* crash triage (see src/crashdiag.cpp): first-chance VEH recorder, armed
 * only while a script runs, so the original exception survives the
 * BAD_STACK-during-unwind that currently kills the process */
extern "C" void __cdecl crashdiag_arm(void);
extern "C" void __cdecl crashdiag_disarm(void);
extern "C" void __cdecl crashdiag_note_vm(void * p);
struct CdGuard {
	CdGuard() { crashdiag_arm(); }
	~CdGuard() { crashdiag_disarm(); }
};

/* ---- big-stack VM thread (2026-10-19 interpreter crash fix) ----
 * Crash dumps (7976/7424/10568): picoc's recursive-descent parser +
 * interpreter recurse on the NATIVE stack; the official demo script
 * (fib/goto/nested structs) exhausts the default 1MB thread stack and the
 * resulting unwind dies with STATUS_BAD_STACK (0xC0000028) - UTF-16
 * string data ends up where return addresses belong. The official VM is a
 * bytecode interpreter with zero native recursion (documented divergence);
 * until that exists, run the whole VM on a dedicated 16MB-stack thread.
 * The main thread blocks in WaitForSingleObject for the whole run, so the
 * output callback stays single-threaded against the channel layer, and
 * threadcount is held >0 for the run (mirrors run_thread_start) so sleep
 * masking never walks the VM heap mid-run from the waiting thread. */
extern volatile long threadcount;

typedef struct {
	char * buffer;
	int length;
	void (*callback)(char * buffer, int length, int type);
} BI_RUN_ARGS;

/* SEH sandbox for the VM run - separate function because __try cannot
 * share a frame with C++ unwinding (C2712). Returns the exception code,
 * 0 when the run completed without a hardware fault. */
static DWORD bi_vm_sandbox_run(Picoc * pc, char * glued)
{
	DWORD code = 0;
	__try {
		PicocParse(pc, "script.c", glued, (int)strlen(glued), TRUE, TRUE, FALSE, FALSE);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		code = GetExceptionCode();
	}
	return code;
}

static void command_interpreter_impl(char * buffer, int length,
                                     void (*callback)(char * buffer, int length, int type));

static DWORD WINAPI bi_vm_thread(LPVOID param) {
	BI_RUN_ARGS * a = (BI_RUN_ARGS *)param;
	command_interpreter_impl(a->buffer, a->length, a->callback);
	return 0;
}

void command_interpreter(char * buffer, int length, void (*callback)(char * buffer, int length, int type)) {
	BI_RUN_ARGS args;
	HANDLE h;
	args.buffer = buffer;
	args.length = length;
	args.callback = callback;
	InterlockedIncrement(&threadcount);
	h = CreateThread(NULL, (SIZE_T)(16 * 1024 * 1024), bi_vm_thread, &args, 0, NULL);
	if (h == NULL) {
		/* no thread: degrade to inline execution (old behavior) */
		InterlockedDecrement(&threadcount);
		command_interpreter_impl(buffer, length, callback);
		return;
	}
	WaitForSingleObject(h, INFINITE);
	CloseHandle(h);
	InterlockedDecrement(&threadcount);
}

static void command_interpreter_impl(char * buffer, int length, void (*callback)(char * buffer, int length, int type)) {
	datap parser;
	char * script;
	int scriptlen;
	char mbuf[32], fbuf[64], cbuf[16], rbuf[12], tbuf[128];
	int i;
	Picoc pc;
	char * glued;
	char msg[128];
	(void)msg;
	CdGuard cd_guard;

	if (length < 4)
		return;

	bi_cb = callback;
	bi_opos = 0;

	data_init(&parser, buffer, length);
	scriptlen = (int)data_int(&parser);
	if (scriptlen <= 0 || scriptlen > BI_SCRIPT_MAX || parser.length < scriptlen)
		return;
	script = data_ptr(&parser, scriptlen);
	if (script == NULL)
		return;

	bi_ndfr = (int)data_int(&parser);
	if (bi_ndfr < 0 || bi_ndfr > BI_MAX_DFR)
		bi_ndfr = 0;
	for (i = 0; i < bi_ndfr; i++) {
		if (bi_arg_z(&parser, mbuf, sizeof(mbuf)) == NULL) { bi_ndfr = i; break; }
		if (bi_arg_z(&parser, fbuf, sizeof(fbuf)) == NULL) { bi_ndfr = i; break; }
		if (bi_arg_z(&parser, cbuf, sizeof(cbuf)) == NULL) { bi_ndfr = i; break; }
		if (bi_arg_z(&parser, rbuf, sizeof(rbuf)) == NULL) { bi_ndfr = i; break; }
		if (bi_arg_z(&parser, tbuf, sizeof(tbuf)) == NULL) { bi_ndfr = i; break; }
		strncpy(bi_dfrs[i].module, mbuf, sizeof(bi_dfrs[i].module) - 1);
		bi_dfrs[i].module[sizeof(bi_dfrs[i].module) - 1] = '\0';
		strncpy(bi_dfrs[i].func, fbuf, sizeof(bi_dfrs[i].func) - 1);
		bi_dfrs[i].func[sizeof(bi_dfrs[i].func) - 1] = '\0';
		bi_dfrs[i].cc = (strcmp(cbuf, "cdecl") == 0) ? 1 : 0;
		strncpy(bi_dfrs[i].ret, rbuf, sizeof(bi_dfrs[i].ret) - 1);
		bi_dfrs[i].ret[sizeof(bi_dfrs[i].ret) - 1] = '\0';
		bi_dfrs[i].argc = bi_split_types(tbuf, &bi_dfrs[i]);
	}

	bi_argc = (int)data_int(&parser);
	if (bi_argc > 0 && parser.length > 0) {
		bi_argv = data_ptr(&parser, bi_argc);
		if (bi_argv == NULL)
			bi_argc = 0;
	}
	else {
		bi_argv = NULL;
		bi_argc = 0;
	}

	/* glue the slot include + script into one parse unit: __dfr.h must be
	 * pulled in before the first dfr_slot_N reference */
	glued = (char *)malloc(scriptlen + 256);
	if (glued == NULL)
		return;
	{
		int off = _snprintf(glued, 64, "#include <__dfr.h>\n");
		if (off < 0)
			off = 0;
		memcpy(glued + off, script, scriptlen);
		off += scriptlen;
		/* official contract: Beacon invokes go(args, alen). PicocParse with
		 * RunIt=TRUE executes top-level statements during parse - append a
		 * top-level trampoline calling go(), else clean-compiling scripts
		 * never execute. */
		off += _snprintf(glued + off, 64, "\nvoid __bi_call() { go(0, 0); }\n__bi_call();\n");
		glued[off] = '\0';
	}

	PicocInitialize(&pc, BI_VM_STACK);
	/* one tracked block = whole VM state is sleepmask-visible (see
	 * binterp_platform.cpp header note) */
	track_memory_add(pc.HeapMemory, BI_VM_STACK, TRACK_MEMORY_MALLOC, TRUE, NULL);
	crashdiag_note_vm(pc.HeapMemory);

	bi_register_dfrs(&pc);

	/* runtime globals (official 4.13 contract) */
	{
		static int          s_argc_dummy; /* VariableDefinePlatformVar needs
		                                     * lvalues that outlive the call */
		static char *       s_argv_dummy;
		s_argc_dummy = bi_argc;
		s_argv_dummy = bi_argv;
		VariableDefinePlatformVar(&pc, NULL, "__argc", &pc.IntType,
			(union AnyValue *)&s_argc_dummy, TRUE);
		VariableDefinePlatformVar(&pc, NULL, "__argv", pc.CharPtrType,
			(union AnyValue *)&s_argv_dummy, TRUE);
	}

	if (PicocPlatformSetExitPoint(&pc) == 0) {
		/* VM sandbox (2026-10-19): a crashing script used to kill the whole
		 * beacon (BAD_STACK during unwind - the dumps show UTF-16 channel
		 * data where return addresses belong). The SEH frame lives in its
		 * own helper so C++ unwinding objects stay legal in this frame. */
		{
			DWORD fault = bi_vm_sandbox_run(&pc, glued);
			if (fault != 0 && bi_cb != NULL) {
				char emsg[128];
				LIT_PUT(f, l_script_faulted);
				_snprintf(emsg, sizeof(emsg) - 1, f, (unsigned long)fault);
				/* text, like the line below it: CALLBACK_ERROR is three big-endian
				 * ints and then text (callback.cpp, post_error_generic), and a bare
				 * string sent that way is read as a code - the team server showed
				 * "Unknown error: 1529699616" for "[-] " (2026-12-06, stageopts) */
				bi_cb(emsg, (int)strlen(emsg), CALLBACK_OUTPUT);
			}
		}
	}
	else {
		char msg[128];
		LIT_PUT(f, l_script_exited);
		_snprintf(msg, sizeof(msg) - 1, f, pc.PicocExitValue);
		if (bi_cb != NULL)
			bi_cb(msg, (int)strlen(msg), CALLBACK_OUTPUT);
	}

	bi_flush();
	track_memory_remove(pc.HeapMemory);
	PicocCleanup(&pc);
	free(glued);
	bi_ndfr = 0;
}

#else /* !_M_X64 */

/* the platform shim references these unconditionally; the x86 build has no
 * VM so they are inert */
void bi_putc_raw(char c) {
	(void)c;
}

/* what an x86 build answers with: the words stay, the text is not in the image (lit.h) */
LIT(l_x86_no_vm, "[-] beacon-interpreter: this build is x86; the interpreter VM ships x64-only\n");

extern "C" void bi_library_init(Picoc * pc) {
	(void)pc;
}

void command_interpreter(char * buffer, int length, void (*callback)(char * buffer, int length, int type)) {
	(void)buffer; (void)length;
	LIT_PUT(t, l_x86_no_vm);
	callback(t, LIT_LEN(l_x86_no_vm), CALLBACK_OUTPUT);
}

#endif
