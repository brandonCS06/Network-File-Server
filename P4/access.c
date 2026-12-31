#include "access.h"

#include <openssl/err.h>
#include <string.h>

SSL_CTX *createServerTLS(const char *cert, const char *key, const char *ca)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_use_certificate_chain_file(ctx, cert) ||
        !SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx) ||
        !SSL_CTX_load_verify_locations(ctx, ca, NULL))
    {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_num_tickets(ctx, 0);
    return ctx;
}

int peerFingerprint(SSL *tls, unsigned char fingerprint[FINGERPRINT_BYTES])
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length;
    X509 *cert = SSL_get0_peer_certificate(tls);
    if (!cert || SSL_get_verify_result(tls) != X509_V_OK ||
        !X509_digest(cert, EVP_sha256(), digest, &length) ||
        length != FINGERPRINT_BYTES)
        return -1;
    memcpy(fingerprint, digest, length);
    return 0;
}
