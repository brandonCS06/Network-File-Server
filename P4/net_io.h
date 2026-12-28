#ifndef NFSD_NET_IO_H
#define NFSD_NET_IO_H

#include <openssl/ssl.h>
#include <stddef.h>
#include <stdint.h>

int acceptTLS(SSL *tls, int64_t deadline);
int readTLS(SSL *tls, unsigned char *data, int length, int64_t deadline);
int64_t monotonicMilliseconds(void);

/*
 * Wait for poll events on a nonblocking socket until an absolute monotonic
 * deadline. Returns 0 when ready, or -1 with errno set on error/timeout.
 */
int waitForSocket(int fd, short events, int64_t deadline);

/*
 * Send a protocol response using one deadline for the entire response.
 * Returns 0 on success or -1 on error/timeout; caller closes on failure.
 * sendText borrows data for this call (NULL is valid for zero length).
 */
int sendOk(SSL *tls);
int sendError(SSL *tls, const char *error_code);
int sendText(SSL *tls, const unsigned char *data, size_t length);

#endif
