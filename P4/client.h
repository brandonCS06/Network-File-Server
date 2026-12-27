#ifndef NFSD_CLIENT_H
#define NFSD_CLIENT_H

struct Server;
struct Client;

/* Run one worker's receive/dispatch loop until EOF or error. */
int handleClient(struct Server *server, struct Client *client);

/*
 * Close the socket and free receive storage, but not the Client itself.
 * The caller must first remove shared references and release open files.
 * Also safe before a newly allocated client has been registered.
 */
void cleanupClient(struct Client *client);

#endif
