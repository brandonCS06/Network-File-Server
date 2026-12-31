#ifndef NFSD_SERVER_INTERNAL_H
#define NFSD_SERVER_INTERNAL_H

#include "access.h"
#include "policy.h"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

/* File-record details are private to file_ops.c. */
struct OpenFile;

/*
 * Each worker owns its client's socket, receive state, and file operations.
 * state_mutex protects membership, authentication status, file claims, counters
 * and policy changes. A fingerprint is published by setting authenticated.
 * Requests pin the policy and their own handles from beginRequest to endRequest.
 * Reload blocks new requests and drains current ones before modifying handles.
 * The accept thread initializes a client before publishing it to a worker.
 */
struct Client {
    int socket_fd;
    SSL *tls;
    unsigned char fingerprint[FINGERPRINT_BYTES];
    int authenticated;

    unsigned char *recv_buffer;
    size_t recv_len;
    size_t recv_capacity;
    int64_t receive_deadline;
    int64_t last_receive_time;
    size_t open_file_count;

    struct OpenFile *open_files;
    int revoked_fds[MAX_CLIENT_FILES];
    size_t revoked_count;

    struct Client *next;
};


struct Server {
    SSL_CTX *ctx;
    const char *policy_path;
    struct Policy *policy;
    pthread_cond_t policy_changed;
    size_t active_requests;
    int reload_pending;
    int stopping;
    int listen_fd;
    int root_fd;
    size_t open_file_count;
    struct Client *clients;

    pthread_mutex_t state_mutex;
    pthread_cond_t workers_finished;
    size_t active_workers;
};

/* Shared-state operations must obey the locking rules above. */
void lockServer(struct Server *server);
void unlockServer(struct Server *server);

/* A non-NULL result must be paired with endRequest before any TLS I/O. */
const struct Identity *beginRequest(struct Server *server, struct Client *client);
void endRequest(struct Server *server);

#endif
