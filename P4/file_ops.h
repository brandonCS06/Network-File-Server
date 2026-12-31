#ifndef NFSD_FILE_OPS_H
#define NFSD_FILE_OPS_H

struct Server;
struct Client;
struct Request;
struct Identity;
struct Policy;

/*
 * Execute a parsed request and send its response. Called by the owning
 * worker without state_mutex held; handlers lock shared state as needed.
 * Returns 0 on a sent response (including ER), or -1 on connection failure.
 */
int handleRequest(struct Server *server, struct Client *client,
                  const struct Request *request);

/* Release all client file claims; caller MUST hold state_mutex. */
void cleanupClientFilesLocked(struct Server *server, struct Client *client);

/* Reload only, under state_mutex after draining all active requests. */
void revokeClientFilesLocked(struct Server *server, struct Client *client,
                             const struct Policy *replacement, const struct Identity *user);

#endif
