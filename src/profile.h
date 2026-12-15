#pragma once

/* One of the three HTTP field slots of a profile - the request URI, the query
 * parameters and the extra headers - is this many bytes. It has to hold a
 * client_max_post_get_size chunk (official ceiling 4096 bytes) after the most
 * expensive official encoding (netbios: two characters a byte = 8.3K), the
 * profile's own decoration (c2lint keeps a client program under 508 bytes) and
 * the base URI; the team server caps a header line at 16384 characters.
 * #286: the slots were 1024 bytes, so a 4096-byte chunk left as its first 1023
 * characters and the team server threw every chunk away. */
#define HTTP_FIELD_MAX 16384

/* the request URI is the uri slot followed by the parameters slot */
#define HTTP_URI_MAX (HTTP_FIELD_MAX * 2)

/* posted with post_error when a request is dropped because a field did not
 * fit - in our private range, above the official codes */
#define ERROR_HTTP_FIELD_OVERFLOW 0x100

typedef struct {
	char * headers;
	char * parameters;
	char * uri;
	char * buffer; /* printing buffer */
	int    blen;
	int    max;    /* max of temp, stage */
	char * temp;   /* something useful */
	char * stage;  /* whateverz */
	void * manager;
} profile;

void profile_setup(profile * prof, int size);
void profile_free(profile * prof,  int size);

/* Append up to four C strings (NULL for the ones not used) to a field of max
 * bytes. Returns the field's new length, or -1 when the text would not fit -
 * the request is then dropped rather than sent with a cut field. */
int profile_field_append(char * field, int max, const char * a, const char * b, const char * c, const char * d);

/* Runs a client program. Returns 0, or -1 when a field it writes does not fit
 * or a transform fails: the request must not be sent then. */
int apply(char * program, int plen, profile * myprofile, char * arg1, int len1, char * arg2, int len2);
int recover(char *program, int plen, char * buffer, int read, int max);
