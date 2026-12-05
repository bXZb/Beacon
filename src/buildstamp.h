#pragma once
/* Build identity stamp. CI (build.yml) overwrites this file at build time
 * with "bstamp:<sha7>:<utc>:<runid>"; local builds carry the dev value.
 * Greppable in the raw dll/exe bytes (C-26 stale-slot forensics).
 * Only a KDEBUG build links it in (src/beacon.cpp, 2026-12-06): a release
 * payload carries no build identity string. */
#define BUILDSTAMP_STRING "bstamp:dev"
