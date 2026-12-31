#ifndef NFSD_SERVER_H
#define NFSD_SERVER_H

#include <openssl/types.h>

/*
 * Serve an existing directory on a validated port.
 * Blocks until the accept loop fails, then waits for worker cleanup.
 * The caller must ignore SIGPIPE and block SIGHUP before creating threads.
 * Returns an EXIT_SUCCESS/EXIT_FAILURE status.
 */
int runServer(unsigned short port, const char *directory, SSL_CTX *ctx,
              const char *policy_path);

#endif
