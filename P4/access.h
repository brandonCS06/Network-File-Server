#ifndef NFSD_ACCESS_H
#define NFSD_ACCESS_H

#include <openssl/ssl.h>

enum Role { DENIED, READER, WRITER };

struct Identity {
    unsigned char fingerprint[32];
    enum Role role;
    char name[65];
    struct Identity *next;
};

/* Loaded before listening; immutable until all workers have exited. */
struct Access {
    SSL_CTX *ctx;
    struct Identity *users;
};

int loadAccess(struct Access *access, const char *cert, const char *key,
               const char *ca, const char *policy);
void freeAccess(struct Access *access);
const struct Identity *identifyPeer(const struct Access *access, SSL *tls);

#endif
