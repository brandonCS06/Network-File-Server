#define _POSIX_C_SOURCE 200809L
#include "server.h"
#include "server_internal.h"
#include "client.h"
#include "config.h"
#include "file_ops.h"
#include "net_io.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Listening socket, worker ownership, shared-state locking, and shutdown. */

struct WorkerArgs {
    struct Server *server;
    struct Client *client;
};

//helper function for locking server
void lockServer(struct Server *server)
{
    int err = pthread_mutex_lock(&server->state_mutex);

    if (err != 0)
    {
        fprintf(stderr, "pthread_mutex_lock: %s\n", strerror(err));
        abort();
    }
}

//helper function for unlocking server
void unlockServer(struct Server *server)
{
    int err = pthread_mutex_unlock(&server->state_mutex);

    if (err != 0)
    {
        fprintf(stderr, "pthread_mutex_unlock: %s\n", strerror(err));
        abort();
    }
}

static void waitForPolicyLocked(struct Server *server)
{
    while (server->reload_pending)
        if (pthread_cond_wait(&server->policy_changed, &server->state_mutex) != 0)
            abort();
}

/* Writer preference: once a replacement is ready, even pipelined requests
 * must wait. Workers still perform independent file I/O concurrently. */
const struct Identity *beginRequest(struct Server *server, struct Client *client)
{
    lockServer(server);
    waitForPolicyLocked(server);
    const struct Identity *user = client->authenticated
        ? lookupIdentity(server->policy, client->fingerprint) : NULL;
    if (user)
        server->active_requests++;
    unlockServer(server);
    return user;
}

void endRequest(struct Server *server)
{
    lockServer(server);
    if (--server->active_requests == 0 && server->reload_pending)
        pthread_cond_broadcast(&server->policy_changed);
    unlockServer(server);
}

static void installPolicy(struct Server *server, struct Policy *replacement)
{
    lockServer(server);
    server->reload_pending = 1;
    while (server->active_requests)
        if (pthread_cond_wait(&server->policy_changed, &server->state_mutex) != 0)
            abort();

    struct Policy *old = server->policy;
    for (struct Client *client = server->clients; client; client = client->next)
    {
        if (!client->authenticated)
            continue;  /* Pending handshakes check the policy at admission. */
        const struct Identity *user = lookupIdentity(replacement, client->fingerprint);
        if (user)
            revokeClientFilesLocked(server, client, replacement, user);
        else
        {
            /* Block buffered frames permanently, even if the fingerprint is
             * restored on another reload before this worker exits. */
            client->authenticated = 0;
            cleanupClientFilesLocked(server, client);
            shutdown(client->socket_fd, SHUT_RDWR);
        }
    }
    server->policy = replacement;
    server->reload_pending = 0;
    pthread_cond_broadcast(&server->policy_changed);
    unlockServer(server);
    freePolicy(old);
}

static void *reloadWorker(void *arg)
{
    struct Server *server = arg;
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGHUP);
    unsigned long generation = 1;
    for (;;)
    {
        int signo;
        int err = sigwait(&signals, &signo);
        if (err == EINTR)
            continue;
        if (err)
        {
            fprintf(stderr, "sigwait: %s\n", strerror(err));
            abort();
        }
        lockServer(server);
        int stopping = server->stopping;
        unlockServer(server);
        if (stopping)
            return NULL;

        /* Parse and validate off the request path. A failure changes nothing. */
        struct Policy *replacement = loadPolicy(server->policy_path);
        if (replacement)
        {
            installPolicy(server, replacement);
            generation++;
        }
        fprintf(stderr, "event=policy_reload generation=%lu result=%s\n",
                generation, replacement ? "success" : "failed");
    }
}

//removes specific client from linked list managed by server struct
static void removeClientLocked(struct Server *server, struct Client *client)
{
    struct Client **current = &server->clients;
    while(*current != NULL && *current != client)
    {
        current = &(*current)->next;
    }

    if(*current == client)
    {
        *current = client->next;
    }
}

// Function to set up the listening socket
static int setupListeningSocket(unsigned short port)
{
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);

    if(listen_fd < 0)
    {
        perror("socket");
        return -1;
    }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));

    // Set up the server address structure
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(port);
    server_addr.sin_addr.s_addr = htonl(INADDR_ANY);


    // Check for errors in bind and listen
    if (bind(listen_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        close(listen_fd);
        return -1;
    }

    // Check for errors in listen
    if (listen(listen_fd, MAX_CLIENTS) < 0) {
        perror("listen");
        close(listen_fd);
        return -1;
    }

    return listen_fd;
}

// Function to accept a client connection
static int acceptClient(int listen_fd)
{
    int fd;

    do
    {
        fd = accept(listen_fd, NULL, NULL);
    } while (fd == -1 && errno == EINTR);

    //check if accept() returned -1
    if (fd < 0) {
        perror("accept");
        return -1;
    }

    return fd;
}

//worker function that handles a client connection
static void *clientWorker(void *arg)
{
    struct WorkerArgs *work = arg;

    struct Server *server = work->server;
    struct Client *client = work->client;

    // We have copied both pointers, so this wrapper is no longer needed.
    free(work);

    // Process requests until disconnect or error
    char username[MAX_IDENTITY_NAME + 1] = "";
    client->tls = SSL_new(server->ctx);
    if (client->tls && SSL_set_fd(client->tls, client->socket_fd) &&
        acceptTLS(client->tls, client->receive_deadline) == 0 &&
        peerFingerprint(client->tls, client->fingerprint) == 0)
    {
        lockServer(server);
        waitForPolicyLocked(server);
        const struct Identity *user = lookupIdentity(server->policy, client->fingerprint);
        if (user)
        {
            client->authenticated = 1;
            strcpy(username, user->name);
        }
        unlockServer(server);
    }

    if (*username)
    {
        fprintf(stderr, "auth=accepted user=%s\n", username);
        client->receive_deadline = monotonicMilliseconds() + IDLE_TIMEOUT_MS;
        if (handleClient(server, client) < 0)
            fprintf(stderr, "Client connection ended with an error\n");
    }
    else
        fprintf(stderr, "auth=denied\n");

    // Remove this client from shared server state
    lockServer(server);
    removeClientLocked(server, client);
    cleanupClientFilesLocked(server, client);
    unlockServer(server);

    // Free resources belonging only to this client
    cleanupClient(client);
    free(client);

    // Notify main that one worker has finished its cleanup
    lockServer(server);

    server->active_workers--;
    if (server->active_workers == 0)
    {
        pthread_cond_broadcast(&server->workers_finished);
    }

    unlockServer(server);

    return NULL;
}

//helper for not destroying synchronization objects
static void stopAndWaitForWorkers(struct Server *server)
{
    lockServer(server);

    // Wake clients that may be blocked in socket read/write
    struct Client *current = server->clients;

    while (current != NULL)
    {
        if (current->socket_fd >= 0)
        {
            shutdown(current->socket_fd, SHUT_RDWR);
        }

        current = current->next;
    }

    // Wait until all workers complete cleanup
    while (server->active_workers > 0)
    {
        int err = pthread_cond_wait(&server->workers_finished,&server->state_mutex);

        if (err != 0)
        {
            fprintf(stderr, "pthread_cond_wait: %s\n",strerror(err));
            abort();
        }
    }

    unlockServer(server);
}

int runServer(unsigned short port, const char *directory, SSL_CTX *ctx,
              const char *policy_path)
{
    struct Server server = {.ctx = ctx, .policy_path = policy_path,
                            .listen_fd = -1, .root_fd = -1};
    server.policy = loadPolicy(policy_path);
    if (!server.policy)
        return EXIT_FAILURE;

    pthread_attr_t detached_attr;
    pthread_t reload_thread;
    int err = pthread_mutex_init(&server.state_mutex, NULL);
    if (err)
        goto free_policy;
    err = pthread_cond_init(&server.workers_finished, NULL);
    if (err)
        goto destroy_mutex;
    err = pthread_cond_init(&server.policy_changed, NULL);
    if (err)
        goto destroy_workers_cond;
    err = pthread_attr_init(&detached_attr);
    if (err)
        goto destroy_policy_cond;
    err = pthread_attr_setdetachstate(&detached_attr, PTHREAD_CREATE_DETACHED);
    if (err)
        goto destroy_attr;

    server.root_fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (server.root_fd < 0)
    {
        perror("open served directory");
        goto destroy_attr;
    }
    server.listen_fd = setupListeningSocket(port);
    if (server.listen_fd < 0)
        goto close_root;
    err = pthread_create(&reload_thread, NULL, reloadWorker, &server);
    if (err)
        goto close_listener;

    // Print server information
    printf("Server listening on port %d, serving directory: %s\n", (int)port, directory);
    fflush(stdout);

    // Main loop to accept and handle clients
    while (1)
    {
        int accepted_fd = acceptClient(server.listen_fd);
        if (accepted_fd < 0)
            break;

        /* Only this thread admits workers; workers only release slots. */
        lockServer(&server);
        int full = server.active_workers >= MAX_CLIENTS;
        unlockServer(&server);
        if (full)
        {
            close(accepted_fd);
            continue;
        }

        int flags = fcntl(accepted_fd, F_GETFL);
        if (flags < 0 || fcntl(accepted_fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
            fcntl(accepted_fd, F_SETFD, FD_CLOEXEC) < 0)
        {
            close(accepted_fd);
            continue;
        }

        // Allocate new client
        struct Client *client = calloc(1, sizeof(*client));

        if (client == NULL)
        {
            perror("calloc");
            close(accepted_fd);
            continue;
        }

        client->socket_fd = accepted_fd;
        client->receive_deadline = monotonicMilliseconds() + HANDSHAKE_TIMEOUT_MS;

        // Allocate worker arguments
        struct WorkerArgs *work = malloc(sizeof(*work));

        if (work == NULL)
        {
            perror("malloc");
            cleanupClient(client);
            free(client);
            continue;
        }

        work->server = &server;
        work->client = client;

        // Register the client and worker BEFORE starting the thread
        lockServer(&server);

        client->next = server.clients;
        server.clients = client;
        server.active_workers++;

        unlockServer(&server);

        // Create the detached worker
        pthread_t thread;

        int err = pthread_create(&thread,&detached_attr,clientWorker,work);

        if (err != 0)
        {
            fprintf(stderr, "pthread_create: %s\n",strerror(err));

            // Thread creation failed.
            // No worker owns these resources.
            lockServer(&server);

            removeClientLocked(&server, client);
            server.active_workers--;

            unlockServer(&server);

            cleanupClient(client);
            free(client);
            free(work);

            continue;
        }

        // Thread now owns client and work.
        // Do not access or free them from main.
    }

    lockServer(&server);
    server.stopping = 1;
    unlockServer(&server);
    if (pthread_kill(reload_thread, SIGHUP) || pthread_join(reload_thread, NULL))
        abort();

close_listener:
    close(server.listen_fd);
    stopAndWaitForWorkers(&server);
close_root:
    close(server.root_fd);
destroy_attr:
    pthread_attr_destroy(&detached_attr);
destroy_policy_cond:
    pthread_cond_destroy(&server.policy_changed);
destroy_workers_cond:
    pthread_cond_destroy(&server.workers_finished);
destroy_mutex:
    pthread_mutex_destroy(&server.state_mutex);
free_policy:
    if (err)
        fprintf(stderr, "Server thread setup: %s\n", strerror(err));
    freePolicy(server.policy);
    /* The accept loop only exits on a fatal error. */
    return EXIT_FAILURE;
}
