#ifndef NFSD_CONFIG_H
#define NFSD_CONFIG_H

#ifndef HANDSHAKE_TIMEOUT_MS
#define HANDSHAKE_TIMEOUT_MS 5000
#endif

#include <stddef.h>

#define FINGERPRINT_BYTES 32  /* SHA-256 */

/* Shared resource limits; timeout macros may be overridden by test builds. */
#define MAX_TRANSFER_BYTES ((size_t)1024 * 1024)
#define MAX_FILENAME_BYTES 255
#define MAX_NUMBER_BYTES 20
#define MAX_HEADER_BYTES (3 + 1 + 1 + MAX_NUMBER_BYTES + 1 + MAX_FILENAME_BYTES + 1)
#define MAX_FRAME_BYTES (MAX_TRANSFER_BYTES + MAX_HEADER_BYTES + 1)
#define MAX_LISTING_BYTES MAX_TRANSFER_BYTES
#define MAX_CLIENTS 64
#define MAX_CLIENT_FILES 32
#define MAX_SERVER_FILES 256
#ifndef IDLE_TIMEOUT_MS
#define IDLE_TIMEOUT_MS 60000
#endif
#ifndef REQUEST_TIMEOUT_MS
#define REQUEST_TIMEOUT_MS 15000
#endif
#ifndef RESPONSE_TIMEOUT_MS
#define RESPONSE_TIMEOUT_MS 15000
#endif

#endif
