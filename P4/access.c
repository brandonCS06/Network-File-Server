#define _POSIX_C_SOURCE 200809L
#include "access.h"

#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void freeAccess(struct Access *access)
{
    SSL_CTX_free(access->ctx);
    while (access->users)
    {
        struct Identity *user = access->users;
        access->users = user->next;
        free(user);
    }
}

static int addIdentity(struct Access *access, const char *line)
{
    char role[16], hex[65], extra;
    struct Identity user = {0};
    if (sscanf(line, " %64[a-zA-Z0-9_.-]%*[ \t]%15s%*[ \t]%64[0-9a-fA-F] %c",
               user.name, role, hex, &extra) != 3 || strlen(hex) != 64)
        return -1;
    if (!strcmp(role, "reader"))
        user.role = READER;
    else if (!strcmp(role, "writer"))
        user.role = WRITER;
    else
        return -1;

    for (size_t i = 0; i < sizeof(user.fingerprint); i++)
        if (sscanf(hex + 2*i, "%2hhx", &user.fingerprint[i]) != 1)
            return -1;

    for (const struct Identity *p = access->users; p; p = p->next)
        if (!memcmp(p->fingerprint, user.fingerprint, sizeof(user.fingerprint)) ||
            !strcmp(p->name, user.name))
            return -1;

    struct Identity *entry = malloc(sizeof(*entry));
    if (!entry)
        return -1;
    user.next = access->users;
    *entry = user;
    access->users = entry;
    return 0;
}

int loadAccess(struct Access *access, const char *cert, const char *key,
               const char *ca, const char *policy)
{
    SSL_CTX *ctx = access->ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_use_certificate_chain_file(ctx, cert) ||
        !SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx) ||
        !SSL_CTX_load_verify_locations(ctx, ca, NULL))
    {
        ERR_print_errors_fp(stderr);
        return -1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_num_tickets(ctx, 0);

    FILE *file = fopen(policy, "r");
    if (!file)
    {
        perror("open access policy");
        return -1;
    }
    char *line = NULL;
    size_t capacity = 0;
    ssize_t n;
    int valid = 1;
    while ((n = getline(&line, &capacity, file)) >= 0)
    {
        if (memchr(line, 0, n) || addIdentity(access, line) < 0)
        {
            valid = 0;
            break;
        }
    }
    free(line);
    valid = valid && feof(file) && !ferror(file) && access->users;
    fclose(file);
    if (!valid)
        fprintf(stderr, "Invalid, duplicate or empty access policy\n");
    return valid ? 0 : -1;
}

const struct Identity *identifyPeer(const struct Access *access, SSL *tls)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length;
    X509 *cert = SSL_get0_peer_certificate(tls);
    if (!cert || SSL_get_verify_result(tls) != X509_V_OK ||
        !X509_digest(cert, EVP_sha256(), digest, &length) || length != 32)
        return NULL;
    for (const struct Identity *p = access->users; p; p = p->next)
        if (!memcmp(p->fingerprint, digest, length))
            return p;
    return NULL;
}
