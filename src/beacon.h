#pragma once

/* ---- KDEBUG: on-target diagnostic tracing (build-time gated) ----
 * Release (default): every K-trace sink compiles to nothing - no file
 * writes, no IOCs. Debug variant (build.ps1 -ExtraProperties
 * BeaconKDebug=true) revives the four C:\\Users\\Public trace sinks for
 * bring-up battles. Call sites go through the KD / KDF / KDGEN3 macros
 * (spawn_trace.h defines KD as well): no-ops in release, so neither the
 * call nor its label string is compiled in. */
#if defined(KDEBUG)
extern "C" {
void spawn_log(const char * msg, long v);
void boftrace(const char * fmt, ...);
void gen3_trace(const char * msg);
}
#  ifndef KD
#    define KD(tag, v)  spawn_log((tag), (long)(v))
#  endif
#  define KDF(...)        boftrace(__VA_ARGS__)
#  define KDGEN3(msg)     gen3_trace(msg)
#else
#  ifndef KD
#    define KD(tag, v)  ((void)0)
#  endif
#  define KDF(...)        ((void)0)
#  define KDGEN3(msg)     ((void)0)
#endif
void beacon(void * lpReserved);
void process_payload(char * buffer, unsigned int length);
void command_shell_callback(char * buffer, int length, int type);
void post_crypt_replay_error(unsigned int diff);

/* task tracking (proto.cpp). output_task tells whose frame is being sent:
 * nobody's (0), a task's, or a job's (then with the job's id). Each
 * transport sends its frames through command_shell_send;
 * command_shell_callback (callback.cpp) tags them first. */
typedef struct {
	unsigned int task_no;
	unsigned int job_id;
	int          has_job;
} task_out;
int  output_task(task_out * out);
unsigned int task_current_no(void);
void task_job_claimed(void);
void task_job_context(unsigned int task_no, unsigned int job_id);
/* a lifecycle frame for a task; job_id < 0 when there is none */
void task_notify(unsigned int type, unsigned int task_no, int job_id, const char * data, int length);
void command_shell_send(char * buffer, int length, int type);
/* int, not BOOL: this header is included ahead of windows.h */
void command_shell_post(char * buffer, int length, int type, int sendNow);
void process_payload(char * buffer, unsigned int length);

/* prototype for our error function */
void post_error(int error, char * fmt, ...); /* error with formatted args, I guess */
void post_error_na(int error);			/* error with no args */
void post_error_d(int error, int arg);  /* error with a single arg */
void post_error_dd(int error, int arg1, int arg2); /* error with two # args */
void post_error_s(int error, char * text); /* error with a single string arg */
void post_error_sd(int error, char * arg1, int arg2); /* error with a string and a # arg */

#define BEACON_PROTO_HTTP         0x00
#define BEACON_PROTO_DNS          0x01
#define BEACON_PROTO_SMB          0x02
#define BEACON_PROTO_TCP_REVERSE  0x04
#define BEACON_PROTO_HTTPS        0x08
#define BEACON_PROTO_TCP_BIND     0x10

#define IS_HTTPS ( (setting_short(SETTING_PROTOCOL) & BEACON_PROTO_HTTPS) == BEACON_PROTO_HTTPS )

extern char myargs[];

typedef struct {
	int  myid;         /* agent id */
	int  length;       /* length of metadata */
	char data[1024];   /* session metadata */
} sessdata;

/* setting constants */
#define SETTING_PROTOCOL   1
#define SETTING_PORT       2
#define SETTING_SLEEPTIME  3
#define SETTING_MAXGET     4
#define SETTING_JITTER     5
#define SETTING_MAXDNS     6
#define SETTING_PUBKEY     7
#define SETTING_DOMAINS    8
#define SETTING_USERAGENT  9
#define SETTING_SUBMITURI  10
#define SETTING_C2_RECOVER 11
#define SETTING_C2_REQUEST 12
#define SETTING_C2_POSTREQ 13
#define DEPRECATED_SETTING_SPAWNTO 14
#define SETTING_PIPENAME   15
#define DEPRECATED_SETTING_KILLDATE_YEAR  16
/* ^ RE-PURPOSED in 4.9 as the BOF allocator (0=VirtualAlloc, 1=MapViewOfFile, 2=HeapAlloc) */
#define SETTING_BOF_ALLOCATOR   16
#define DEPRECATED_SETTING_KILLDATE_MONTH 17
/* ^ RE-PURPOSED in 4.9 as the syscall method selector (BeaconSyscallMethod) */
#define SETTING_SYSCALL_METHOD  17
#define DEPRECATED_SETTING_KILLDATE_DAY   18
#define SETTING_DNS_IDLE       19
#define SETTING_DNS_SLEEP      20
#define SETTING_C2_VERB_GET    26
#define SETTING_C2_VERB_POST   27
#define SETTING_C2_CHUNK_POST  28
#define SETTING_SPAWNTO_X86    29
#define SETTING_SPAWNTO_X64    30
#define SETTING_CRYPTO_SCHEME  31
#define SETTING_PROXY_CONFIG   32
#define SETTING_PROXY_USER     33
#define SETTING_PROXY_PASSWORD 34
#define SETTING_PROXY_BEHAVIOR 35
// #define DEPRECATED_SETTING_INJECT_OPTIONS 36  (...RE-PURPOSED in 4.5)
#define SETTING_WATERMARK_HASH 36
#define SETTING_WATERMARK      37
#define SETTING_CLEANUP        38
#define SETTING_CFG_CAUTION    39
#define SETTING_KILLDATE       40
#define SETTING_GARGLE_NOOK     41
#define SETTING_GARGLE_SECTIONS 42
#define SETTING_PROCINJ_PERMS_I     43
#define SETTING_PROCINJ_PERMS       44
#define SETTING_PROCINJ_MINALLOC    45
#define SETTING_PROCINJ_TRANSFORM_X86 46
#define SETTING_PROCINJ_TRANSFORM_X64 47
#define DEPRECATED_SETTING_PROCINJ_ALLOWED     48
/* ^ RE-PURPOSED in 4.9: 1 = BOFs reuse injected memory (bof_reuse_memory) */
#define SETTING_BOF_REUSE_MEMORY   48
#define SETTING_BINDHOST            49
#define SETTING_HTTP_NO_COOKIES     50
#define SETTING_PROCINJ_EXECUTE     51
#define SETTING_PROCINJ_ALLOCATOR   52
#define SETTING_PROCINJ_STUB        53 /* NOTE: this is a fake constant. It's the MD5 sum of cobaltstrike.jar. This constant is used
										* because it will show in the decompiled Java source code for Cobalt Strike */
#define SETTING_HOST_HEADER         54
#define SETTING_EXIT_FUNK           55
#define SETTING_SSH_BANNER          56
#define SETTING_SMB_FRAME_HEADER    57
#define SETTING_TCP_FRAME_HEADER    58
#define SETTING_HEADERS_REMOVE      59

#define SETTING_DNS_BEACON_BEACON             60
#define SETTING_DNS_BEACON_GET_A              61
#define SETTING_DNS_BEACON_GET_AAAA           62
#define SETTING_DNS_BEACON_GET_TXT            63
#define SETTING_DNS_BEACON_PUT_METADATA       64
#define SETTING_DNS_BEACON_PUT_OUTPUT         65

#define SETTING_DNSRESOLVER                   66
#define SETTING_DOMAIN_STRATEGY               67
#define SETTING_DOMAIN_STRATEGY_SECONDS       68
#define SETTING_DOMAIN_STRATEGY_FAIL_X        69
#define SETTING_DOMAIN_STRATEGY_FAIL_SECONDS  70

#define SETTING_MAX_RETRY_STRATEGY_ATTEMPTS   71
#define SETTING_MAX_RETRY_STRATEGY_INCREASE   72
#define SETTING_MAX_RETRY_STRATEGY_DURATION   73

/* 4.9 additions (parsed generically by settings_init; consumed where noted) */
#define SETTING_BOF_RESOURCE      74 /* .process-inject.bof_res blob → BeaconAddValue("bof_res") */
#define SETTING_HOST_PROFILES     75 /* 4.9 Host Profiles, up to 1024B — hostprof_reload/apply */
#define SETTING_DATA_STORE_SIZE   76 /* .stage.data_store_size */

/* our various funks */
#define EXIT_FUNK_PROCESS 0
#define EXIT_FUNK_THREAD  1

#define HOST_STRATEGY_ROUND_ROBIN 0
#define HOST_STRATEGY_RANDOM      1
#define HOST_STRATEGY_EVENT       2

/* settings related code - C linkage: channel_doh.c is a C translation
 * unit (dnsb x86/x64 link both worlds; CI 2026-11-05) */
#ifdef __cplusplus
extern "C" {
#endif
unsigned short setting_short(int field);
unsigned int   setting_int(int field);
char *         setting_ptr(int field);
unsigned int   setting_len(int field);      /* strlen semantics (ASCIIZ settings) */
void           setting_apply_int(int field, int value); /* live-table write (C-58 gate toggle) */
unsigned int   setting_length(int field);   /* malloc'd blob size (binary TLV settings) */
#ifdef __cplusplus
}
#endif

/* maintenance */
void settings_init(void * bptr);
void * get_beacon_ptr();
/* the sleep-mask object patched into the SSSS region: decode it (flag:
 * 4.10+ entry contract), or just ask for the flag */
int sleepmask_decode(char * out, int max, int * contract410);
int sleepmask_contract(void);
/* the size the TS patches behind the marker (16384, 65536 on the x64 sleeve) */
#ifndef SLEEPMASK_REGION_PATCH
#define SLEEPMASK_REGION_PATCH 16384
#endif

/* yes, this is useful! */
unsigned int bigger_rand();

/* debugging! FTW */
// void dlog(char * fmt, ...);

/* DoH beacon (4.11 parity): dns-beacon comm_mode dns-over-https */
#define SETTING_DOH_MODE       77
#define SETTING_DOH_SERVER     78
#define SETTING_DOH_VERB       79
#define SETTING_DOH_USERAGENT  80
#define SETTING_DOH_ACCEPT     81
#define SETTING_PROCINJ_DRIP_SIZE   82 /* .process-inject.drip_size - 4.12 drip-loading, chunked remote writes */
#define SETTING_PROCINJ_DRIP_DELAY  83
/* tier-2 item6 (4.12 UDC2): packed BOF (command-100 wire format), its
 * binary-safe total length, and the 'go' entry offset */
#define SETTING_UDC2_BOF       87
#define SETTING_UDC2_LENGTH    88
#define SETTING_UDC2_ENTRY     89

/* tier-3 item11: 4.13 checkin_delay - push the first check-in out by a
 * profile-set delay (ms) to break process-creation/event correlation */
#define SETTING_CHECKIN_DELAY  90
/* tier-3 item11: 4.10 http-beacon data_required_length - the team server
 * pads "nothing to do" 200 responses with exactly this many bytes so a
 * decoy 200-with-no-body responder is distinguishable; the beacon treats
 * a body of exactly this length as idle (channel.cpp/_http_get) */
#define SETTING_DATA_REQUIRED_LENGTH 91
/* C-56 (4.11 http shaping): 0 = legacy behavior, non-zero = official caps.
 * 92 caps the POST body (chunks large posts); 94 caps file-download bytes
 * per check-in cycle in the chunked-GET mode (official default 4096). */
#define SETTING_HTTP_POST_MAX        92
#define SETTING_HTTP_DL_PACKET       94
/* C-56 (4.11 DoH): route resolver requests through an HTTP proxy */
#define SETTING_DOH_PROXY_SERVER     95
/* C-56 (4.12 rdll drip-loading): informational twins of the DRIPC201
 * marker the TS patches into the stage image for the reflective loader
 * (the marker is authoritative - it is readable before settings init) */
#define SETTING_RDLL_DRIP            84
#define SETTING_RDLL_DRIP_DELAY      85
/* C-58 BeaconGate (4.10): 96 = per-API bitmask, 97 = mode flags (bit0=All) */
#define SETTING_BEACON_GATE_API      96
#define SETTING_BEACON_GATE_MODE     97

/* 4.12 UDC2 (beacon_udc2.cpp) - beacon.h is included before windows.h
 * in some translation units, so spell the return types out */
#ifdef __cplusplus
extern "C" {
#endif
int  udc2_enabled(void);
int  udc2_init(void);
int  udc2_cycle(char * recv, int max);
void udc2_close(void);
void udc2_queue(char * data, int length);
#ifdef __cplusplus
}
#endif
