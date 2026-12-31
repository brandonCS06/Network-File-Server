#ifndef NFSD_POLICY_H
#define NFSD_POLICY_H

#include "config.h"

enum Permission { PERM_NONE = 0, PERM_READ = 1, PERM_WRITE = 2 };
enum Role { READER, WRITER };

struct FilePermission;

struct Identity {
    unsigned char fingerprint[FINGERPRINT_BYTES];
    enum Role role;
    char name[65];
    struct FilePermission *files;
    struct Identity *next;
};

/* Immutable from startup until all workers have exited. */
struct Policy {
    int per_file;
    struct Identity *users;
};

struct Policy *loadPolicy(const char *path);
void freePolicy(struct Policy *policy);

/* The result belongs to the policy. Never retain it in a client or handle. */
const struct Identity *lookupIdentity(const struct Policy *policy,
                                      const unsigned char fingerprint[FINGERPRINT_BYTES]);
unsigned int filePermissions(const struct Policy *policy, const struct Identity *user,
                             const char *filename);

#endif
