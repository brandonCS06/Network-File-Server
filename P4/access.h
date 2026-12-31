#ifndef NFSD_ACCESS_H
#define NFSD_ACCESS_H

#include "config.h"
#include <openssl/ssl.h>

/* The caller owns the context and frees it with SSL_CTX_free. */
SSL_CTX *createServerTLS(const char *cert, const char *key, const char *ca);

/* Copy the verified leaf certificate's SHA-256 fingerprint after handshake. */
int peerFingerprint(SSL *tls, unsigned char fingerprint[FINGERPRINT_BYTES]);

#endif
