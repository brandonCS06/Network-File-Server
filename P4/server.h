#ifndef NFSD_SERVER_H
#define NFSD_SERVER_H

#include <openssl/types.h>

struct Policy;

/*
 * Serve an existing directory on a validated port.
 * Blocks until the accept loop fails, then waits for worker cleanup.
 * The process must ignore SIGPIPE before calling this function.
 * Returns an EXIT_SUCCESS/EXIT_FAILURE status.
 */
int runServer(unsigned short port, const char *directory, SSL_CTX *ctx,
              const struct Policy *policy);

#endif
