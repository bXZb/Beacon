#pragma once
/* Lightweight spawn-path tracing (round 23): file-write trace points in the
 * spawn/inject/link chain. One shared implementation lives in spawn.cpp
 * (NOT per-site inlined - the x86 sleeve has a 2KB size margin). Writes to
 * C:\Users\Public\spawn_trace.txt. */
#include <windows.h>

#ifdef __cplusplus
extern "C"
#endif
void spawn_log(const char * msg, long v);

/* Call sites go through KD(tag, value), never spawn_log() directly. In a
 * release build the macro expands to nothing, so the call AND its label
 * string are gone; a direct call only reaches the empty release stub and
 * the string still lands in .rdata (2026-12-06: 174 direct calls left 153
 * diagnostic labels in an exported payload). beacon.h defines the same
 * macro - the guard keeps a translation unit that includes both happy. */
#ifndef KD
#  if defined(KDEBUG)
#    define KD(tag, v)      spawn_log((tag), (long)(v))
#  else
#    define KD(tag, v)      ((void)0)
#  endif
#endif
