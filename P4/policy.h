#ifndef NFSD_POLICY_H
#define NFSD_POLICY_H

#include "config.h"

#define MAX_IDENTITY_NAME 64

enum Permission { PERM_NONE = 0, PERM_READ = 1, PERM_WRITE = 2 };
enum Role { READER, WRITER };

struct FilePermission;

struct Identity {
    unsigned char fingerprint[FINGERPRINT_BYTES];
    enum Role role;
    char name[MAX_IDENTITY_NAME + 1];
    struct FilePermission *files;
    struct Identity *next;
};

/* Each loaded policy is immutable. Reload replaces the entire object. */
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
