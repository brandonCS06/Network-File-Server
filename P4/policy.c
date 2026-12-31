#define _POSIX_C_SOURCE 200809L
#include "policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct FilePermission {
    struct FilePermission *next;
    unsigned int permissions;
    char filename[];
};

void freePolicy(struct Policy *policy)
{
    if (!policy)
        return;
    while (policy->users)
    {
        struct Identity *user = policy->users;
        policy->users = user->next;
        while (user->files)
        {
            struct FilePermission *file = user->files;
            user->files = file->next;
            free(file);
        }
        free(user);
    }
    free(policy);
}

const struct Identity *lookupIdentity(const struct Policy *policy,
                                      const unsigned char fingerprint[FINGERPRINT_BYTES])
{
    for (const struct Identity *user = policy->users; user; user = user->next)
        if (!memcmp(user->fingerprint, fingerprint, FINGERPRINT_BYTES))
            return user;
    return NULL;
}

static struct Identity *findUser(struct Policy *policy, const char *name)
{
    for (struct Identity *user = policy->users; user; user = user->next)
        if (!strcmp(user->name, name))
            return user;
    return NULL;
}

static unsigned int findGrant(const struct Identity *user, const char *filename)
{
    for (const struct FilePermission *file = user->files; file; file = file->next)
        if (!strcmp(file->filename, filename))
            return file->permissions;
    return PERM_NONE;
}

unsigned int filePermissions(const struct Policy *policy, const struct Identity *user,
                             const char *filename)
{
    unsigned int ceiling = user->role == WRITER ? PERM_READ | PERM_WRITE : PERM_READ;
    return policy->per_file ? ceiling & findGrant(user, filename) : ceiling;
}

/* Split one field, leaving the remainder intact for names containing spaces. */
static char *field(char **rest)
{
    char *start = *rest;
    char *end = start + strcspn(start, " \t");
    if (*end)
        *end++ = '\0';
    *rest = end + strspn(end, " \t");
    return start;
}

static int addIdentity(struct Policy *policy, const char *name, char *rest)
{
    const char *role = field(&rest);
    const char *hex = field(&rest);
    const char *valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
    struct Identity user = {0};
    if (!*name || strlen(name) >= sizeof(user.name) || name[strspn(name, valid)] ||
        *rest || strlen(hex) != 2 * FINGERPRINT_BYTES ||
        hex[strspn(hex, "0123456789abcdefABCDEF")])
        return -1;

    strcpy(user.name, name);
    if (!strcmp(role, "reader"))
        user.role = READER;
    else if (!strcmp(role, "writer"))
        user.role = WRITER;
    else
        return -1;

    for (size_t i = 0; i < FINGERPRINT_BYTES; i++)
        if (sscanf(hex + 2*i, "%2hhx", &user.fingerprint[i]) != 1)
            return -1;
    if (findUser(policy, name) || lookupIdentity(policy, user.fingerprint))
        return -1;

    struct Identity *entry = malloc(sizeof(*entry));
    if (!entry)
        return -1;
    user.next = policy->users;
    *entry = user;
    policy->users = entry;
    return 0;
}

static int addGrant(struct Policy *policy, char *rest)
{
    struct Identity *user = findUser(policy, field(&rest));
    const char *mode = field(&rest);
    const char *name = rest;
    size_t length = strlen(name);
    if (!user || !length || length > MAX_FILENAME_BYTES ||
        !strcmp(name, ".") || !strcmp(name, "..") || strpbrk(name, "/|\t\r") ||
        name[length - 1] == ' ' || findGrant(user, name))
        return -1;

    unsigned int permissions;
    if (!strcmp(mode, "r"))
        permissions = PERM_READ;
    else if (!strcmp(mode, "w"))
        permissions = PERM_WRITE;
    else if (!strcmp(mode, "rw"))
        permissions = PERM_READ | PERM_WRITE;
    else
        return -1;
    if (user->role == READER && (permissions & PERM_WRITE))
        return -1;

    struct FilePermission *file = malloc(sizeof(*file) + length + 1);
    if (!file)
        return -1;
    memcpy(file->filename, name, length + 1);
    file->permissions = permissions;
    file->next = user->files;
    user->files = file;
    return 0;
}

static int parseLine(struct Policy *policy, char *line, size_t number)
{
    char *rest = line + strspn(line, " \t");
    char *first = field(&rest);
    if (number == 1 && !strcmp(first, "version") && !strcmp(rest, "2"))
    {
        policy->per_file = 1;
        return 0;
    }
    if (!policy->per_file)
        return addIdentity(policy, first, rest);
    if (!*first)
        return 0;
    if (!strcmp(first, "user"))
    {
        const char *name = field(&rest);
        return addIdentity(policy, name, rest);
    }
    if (!strcmp(first, "allow"))
        return addGrant(policy, rest);
    return -1;
}

struct Policy *loadPolicy(const char *path)
{
    FILE *file = fopen(path, "r");
    if (!file)
    {
        perror("open access policy");
        return NULL;
    }
    struct Policy *policy = calloc(1, sizeof(*policy));
    if (!policy)
    {
        fclose(file);
        return NULL;
    }

    char *line = NULL;
    size_t capacity = 0, number = 0;
    ssize_t n;
    while ((n = getline(&line, &capacity, file)) >= 0)
    {
        number++;
        if (n && line[n-1] == '\n')
            line[--n] = '\0';
        if (n && line[n-1] == '\r')
            line[--n] = '\0';
        if (memchr(line, 0, n) || parseLine(policy, line, number) < 0)
        {
            fprintf(stderr, "Invalid access policy at line %zu\n", number);
            goto failed;
        }
    }
    if (!feof(file) || ferror(file) || !policy->users)
    {
        fprintf(stderr, "Unreadable or empty access policy\n");
        goto failed;
    }
    free(line);
    fclose(file);
    return policy;

failed:
    free(line);
    fclose(file);
    freePolicy(policy);
    return NULL;
}
