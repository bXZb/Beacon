#pragma once
#include "profile.h"

void hostprof_reload(void);
/* A profile whose host-name is the C2 host swaps in its own URIs and adds its
 * headers and parameters. The URI has to be in place before the client program
 * runs - output appended to the URI comes after it - and the headers and
 * parameters are added after it, behind the ones the program put there.
 * hostprof_uri: the URI for that request, "" when the profile sets none, NULL
 * when no profile matches. hostprof_apply: 0 when its text does not fit. */
const char * hostprof_uri(const char * hostname, int is_post);
int  hostprof_apply(const char * hostname, profile * p, int is_post);
int  hostprof_count(void);
const char * hostprof_host_at(int index);
const char * hostprof_get_uri_at(int index);
const char * hostprof_post_uri_at(int index);
