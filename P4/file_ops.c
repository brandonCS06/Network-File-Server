#define _POSIX_C_SOURCE 200809L
#include "file_ops.h"
#include "server_internal.h"
#include "config.h"
#include "net_io.h"
#include "protocol.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* File records and handlers; shared claims are guarded by state_mutex. */

struct OpenFile {
    int client_fd;
    int system_fd;
    char mode;
    char *filename;
    dev_t device;
    ino_t inode;

    struct OpenFile *next;
};

/* Only owned response bytes and static error codes survive endRequest. */
struct TextResponse {
    unsigned char *data;
    size_t length;
};

/* Keep recent revoked numbers separate from live claims. A successful OP
 * may reuse a number, but a new grant alone never revives an old handle. */
static size_t revokedIndex(const struct Client *client, int fd)
{
    for (size_t i = 0; i < client->revoked_count; i++)
        if (client->revoked_fds[i] == fd)
            return i;
    return client->revoked_count;
}

static int forgetRevoked(struct Client *client, int fd)
{
    size_t i = revokedIndex(client, fd);
    if (i == client->revoked_count)
        return 0;
    client->revoked_count--;
    memmove(&client->revoked_fds[i], &client->revoked_fds[i+1],
            (client->revoked_count - i) * sizeof(int));
    return 1;
}

//Find the OS descriptor associated with a client descriptor
static struct OpenFile *findOpenFile(struct Client *client, int client_fd)
{
    struct OpenFile *current = client->open_files;

    // Loop through the linked list of open files to find the matching client descriptor
    while (current != NULL)
    {
        if (current->client_fd == client_fd)
        {
            return current;
        }
        current = current->next;
    }

    return NULL; // File not found
}

// Determine the access status of a file across all clients; returns 'w' for write, 'r' for read, '-' for no access
static char fileAccessStatus(const struct Server *server, const char *filename,
                             const struct stat *identity)
{
    char status = '-';

    for(const struct Client *client = server->clients; client != NULL; client = client->next)
    {
        for(const struct OpenFile *file = client->open_files; file!= NULL; file = file->next)
        {
            if (strcmp(file->filename, filename) != 0 &&
                (identity == NULL || file->device != identity->st_dev ||
                 file->inode != identity->st_ino))
            {
                continue;
            }
            if(file->mode == 'W')
            {
                return 'w';
            }

            status = 'r';
        }
    }

    return status;
}

/* Independent directory offsets for listings and exact-name checks. */
static DIR *openDirectory(int root_fd)
{
    int fd = openat(root_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    DIR *dir = fdopendir(fd);
    if (!dir)
        close(fd);
    return dir;
}

/* A case-insensitive filesystem can resolve an ACL name to a different
 * directory entry. Check the spelling at ACL open or legacy migration.
 * If absent, only an exclusive create may proceed. */
static int exactEntry(int root_fd, const char *filename)
{
    DIR *dir = openDirectory(root_fd);
    if (!dir)
        return -1;
    int found = 0;
    for (;;)
    {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry)
        {
            if (errno)
                found = -1;
            break;
        }
        if (!strcmp(entry->d_name, filename))
        {
            found = 1;
            break;
        }
    }
    return closedir(dir) == 0 ? found : -1;
}

// Validate the opened descriptor before truncating or publishing it.
static const char *handleOpen(struct Server *server, struct Client *client,
                              char mode, int client_fd, const char *filename)
{
    if ((mode != 'R' && mode != 'W') || filename == NULL ||
        filename[0] == '\0' || strlen(filename) > MAX_FILENAME_BYTES ||
        strchr(filename, '/') != NULL || strcmp(filename, ".") == 0 ||
        strcmp(filename, "..") == 0 || findOpenFile(client, client_fd) != NULL)
        return "01";

    int flags = O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    flags |= mode == 'R' ? O_RDONLY : O_WRONLY | O_CREAT;
    if (server->policy->per_file)
    {
        int exists = exactEntry(server->root_fd, filename);
        if (exists < 0)
            return "10";
        if (!exists && mode == 'R')
            return "11";
        if (!exists)
            flags |= O_EXCL;
    }

    struct OpenFile *entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
        return "10";
    entry->filename = strdup(filename);
    if (entry->filename == NULL)
    {
        free(entry);
        return "10";
    }

    const char *error = "10";
    int system_fd = -1;
    lockServer(server);
    if (client->open_file_count >= MAX_CLIENT_FILES ||
        server->open_file_count >= MAX_SERVER_FILES)
        goto rejected;

    char status = fileAccessStatus(server, filename, NULL);
    if (status == 'w' || (status == 'r' && mode == 'W'))
    {
        error = status == 'w' ? "14" : "13";
        goto rejected;
    }

    system_fd = openat(server->root_fd, filename, flags, 0644);
    if (system_fd < 0)
    {
        if (errno == ENOENT)
            error = "11";
        else if (errno == EEXIST && (flags & O_EXCL))
            error = "15";
        goto rejected;
    }

    struct stat st;
    if (fstat(system_fd, &st) < 0 || !S_ISREG(st.st_mode))
        goto rejected;

    if (server->policy->per_file && st.st_nlink != 1)
    {
        error = "15";
        goto rejected;
    }

    /* Hard-link aliases must obey the same reader/writer exclusion. */
    status = fileAccessStatus(server, filename, &st);
    if (status == 'w' || (status == 'r' && mode == 'W'))
    {
        error = status == 'w' ? "14" : "13";
        goto rejected;
    }
    if (mode == 'W' && ftruncate(system_fd, 0) < 0)
        goto rejected;

    entry->client_fd = client_fd;
    entry->system_fd = system_fd;
    entry->mode = mode;
    entry->device = st.st_dev;
    entry->inode = st.st_ino;
    entry->next = client->open_files;
    client->open_files = entry;
    forgetRevoked(client, client_fd);
    client->open_file_count++;
    server->open_file_count++;
    unlockServer(server);
    return NULL;

rejected:
    if (system_fd >= 0)
        close(system_fd);
    unlockServer(server);
    free(entry->filename);
    free(entry);
    return error;
}

//Process RE
static const char *handleRead(const struct OpenFile *file,
                              size_t requested, struct TextResponse *response)
{
    //make sure file was opened for reading
    if(file->mode != 'R')
    {
        return "01";
    }

    //handle a request for zero bytes
    if(requested == 0)
    {
        return NULL;
    }

    //ensure requested count fits in ssize_t
    if(requested > MAX_TRANSFER_BYTES || requested > (size_t)SSIZE_MAX)
    {
        return "01";
    }

    //allocate buffer for requested type
    unsigned char *buffer = malloc(requested);
    if (buffer == NULL)
    {
        return "10";
    }

    //read from OS fd
    ssize_t bytesRead;

    // Retry on interrupt
    do
    {
        bytesRead = read(file->system_fd, buffer, requested);
    }
    while(bytesRead == -1 && errno == EINTR);

    //handle read errors
    if(bytesRead == -1)
    {
        free(buffer);
        return "10";
    }

    response->data = buffer;
    response->length = (size_t)bytesRead;
    return NULL;
}

//	Process WR
static const char *handleWrite(const struct OpenFile *file,
                               const unsigned char *data, size_t length)
{
    //confirm writing is enabled
    if(file->mode != 'W')
    {
        return "01";
    }

    //validate data pointer
    if(length > MAX_TRANSFER_BYTES || (length > 0 && data == NULL))
    {
        return "01";
    }

    //track how many bytes have been written
    size_t totalWritten = 0;

    //continue until every byte has been written
    while(totalWritten < length)
    {
        size_t remaining = length - totalWritten;

        //do not request more than ssize_t can represent
        if(remaining > (size_t)SSIZE_MAX)
        {
            remaining = (size_t)SSIZE_MAX;
        }

        ssize_t bytesWritten = write(file->system_fd, data + totalWritten, remaining);

        //handle interruptions
        if(bytesWritten == -1 && errno == EINTR)
        {
            continue;
        }

        if(bytesWritten <= 0)
        {
            return "10";
        }

        totalWritten += (size_t)bytesWritten;
    }

    return NULL;
}

/* All release paths remove the record and adjust both counters exactly once. */
static int releaseFileLocked(struct Server *server, struct Client *client,
                             struct OpenFile **link)
{
    struct OpenFile *file = *link;
    *link = file->next;
    client->open_file_count--;
    server->open_file_count--;
    int result = close(file->system_fd);
    free(file->filename);
    free(file);
    return result;
}

static const char *handleClose(struct Server *server, struct Client *client, int client_fd)
{
    lockServer(server);
    struct OpenFile **link = &client->open_files;
    while (*link && (*link)->client_fd != client_fd)
        link = &(*link)->next;

    const char *error = NULL;
    if (*link)
    {
        if (releaseFileLocked(server, client, link) < 0)
            error = "10";
    }
    else if (!forgetRevoked(client, client_fd))
        error = "12";
    unlockServer(server);
    return error;
}

void cleanupClientFilesLocked(struct Server *server, struct Client *client)
{
    while (client->open_files)
        releaseFileLocked(server, client, &client->open_files);
}

static int stillAuthorized(const struct Server *server, const struct Policy *replacement,
                           const struct Identity *user, const struct OpenFile *file)
{
    unsigned int required = file->mode == 'W' ? PERM_WRITE : PERM_READ;
    if (!(filePermissions(replacement, user, file->filename) & required))
        return 0;
    if (!replacement->per_file)
        return 1;

    /* A handle opened under the legacy policy may have used a filesystem
     * alias. Require the exact directory entry and original file identity. */
    struct stat st;
    return fstatat(server->root_fd, file->filename, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISREG(st.st_mode) && st.st_nlink == 1 &&
           st.st_dev == file->device && st.st_ino == file->inode &&
           (server->policy->per_file || exactEntry(server->root_fd, file->filename) == 1);
}

void revokeClientFilesLocked(struct Server *server, struct Client *client,
                             const struct Policy *replacement, const struct Identity *user)
{
    struct OpenFile **link = &client->open_files;
    while (*link)
    {
        struct OpenFile *file = *link;
        if (stillAuthorized(server, replacement, user, file))
        {
            link = &file->next;
            continue;
        }
        if (client->revoked_count == MAX_CLIENT_FILES)
            forgetRevoked(client, client->revoked_fds[0]);
        client->revoked_fds[client->revoked_count++] = file->client_fd;
        releaseFileLocked(server, client, link);
    }
}

//Append a line to the listing buffer; returns 0 on success, -1 on failure
static int appendListingLine(char **buffer,size_t *length,size_t *capacity,char status,const char *name)
{
    size_t name_len = strlen(name);

    //Check for potential overflow when calculating the required buffer size
    if(name_len > SIZE_MAX - 3 || *length > SIZE_MAX - (name_len + 3))
    {
        return -1;
    }

    size_t needed = *length + name_len + 3; // Status + space + filename + newline
    if (needed > MAX_LISTING_BYTES)
        return -1;

    if (needed > *capacity)
    {
        size_t new_capacity = *capacity == 0 ? 256 : *capacity;
        while (new_capacity < needed)
        {
            if (new_capacity > MAX_LISTING_BYTES / 2)
            {
                new_capacity = MAX_LISTING_BYTES;
                break;
            }
            new_capacity *= 2;
        }

        char *temp = realloc(*buffer, new_capacity);
        if (temp == NULL)
            return -1;

        *buffer = temp;
        *capacity = new_capacity;
    }

    char *out = *buffer + *length;
    out[0] = status;
    out[1] = ' ';
    memcpy(out + 2, name, name_len);
    out[2 + name_len] = '\n';
    *length = needed;
    return 0;
}

/* Build a complete listing while the policy is pinned. */
static const char *handleList(struct Server *server, const struct Identity *user,
                              struct TextResponse *response)
{
    DIR *dir = openDirectory(server->root_fd);
    if (!dir)
        return "10";
    int directory_fd = dirfd(dir);

    char *listing = NULL;
    size_t listing_len = 0;
    size_t listing_capacity = 0;
    int failed = 0;

    for (;;)
    {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (entry == NULL)
        {
            if (errno != 0)
                failed = 1;
            break;
        }

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0 ||
            filePermissions(server->policy, user, entry->d_name) == PERM_NONE)
            continue;

        struct stat st;
        int stat_result = fstatat(directory_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW);
        int stat_errno = errno;

        if (stat_result < 0)
        {
            // A file might disappear while the directory is scanned.
            if (stat_errno == ENOENT)
            {
                continue;
            }
            failed = 1;
            break;
        }

        // Listing regular files only is our simplifying design choice.
        if (!S_ISREG(st.st_mode) || (server->policy->per_file && st.st_nlink != 1))
            continue;

        lockServer(server);

        char status = fileAccessStatus(server, entry->d_name, &st);

        unlockServer(server);

        if (appendListingLine(&listing, &listing_len,&listing_capacity,status, entry->d_name) < 0)
        {
            failed = 1;
            break;
        }
    }

    if (closedir(dir) < 0)
        failed = 1;

    if (failed)
    {
        free(listing);
        return "10";
    }
    response->data = (unsigned char *)listing;
    response->length = listing_len;
    return NULL;
}

/* The caller pins the policy and this client's file records. NULL means
 * success. All other return values are static protocol error codes. */
static const char *executeRequest(struct Server *server, struct Client *client,
                                  const struct Identity *user, const struct Request *request,
                                  struct TextResponse *response)
{
    int fd = request->client_fd;
    switch (request->type)
    {
        case REQUEST_OPEN:
        {
            char filename[MAX_FILENAME_BYTES + 1];
            memcpy(filename, request->filename, request->filename_len);
            filename[request->filename_len] = '\0';
            unsigned int required = request->mode == 'W' ? PERM_WRITE : PERM_READ;
            if (!(filePermissions(server->policy, user, filename) & required))
                return "15";
            return handleOpen(server, client, request->mode, fd, filename);
        }
        case REQUEST_READ:
        case REQUEST_WRITE:
        {
            int writing = request->type == REQUEST_WRITE;
            if ((writing && user->role != WRITER) ||
                revokedIndex(client, fd) < client->revoked_count)
                return "15";
            const struct OpenFile *file = findOpenFile(client, fd);
            if (!file)
                return "12";
            unsigned int required = writing ? PERM_WRITE : PERM_READ;
            if (!(filePermissions(server->policy, user, file->filename) & required))
                return "15";
            if (server->policy->per_file)
            {
                struct stat st;
                if (fstat(file->system_fd, &st) < 0 || st.st_nlink != 1)
                    return "15";
            }
            if (writing)
                return handleWrite(file, request->payload, request->count);
            return handleRead(file, request->count, response);
        }
        case REQUEST_CLOSE:
            return handleClose(server, client, fd);
        case REQUEST_LIST:
            return handleList(server, user, response);
        default:
            return "01";
    }
}

int handleRequest(struct Server *server, struct Client *client, const struct Request *request)
{
    static const char *const operations[] = {
        [REQUEST_LIST] = "LI", [REQUEST_OPEN] = "OP", [REQUEST_READ] = "RE",
        [REQUEST_WRITE] = "WR", [REQUEST_CLOSE] = "CL"
    };
    if ((unsigned)request->type >= sizeof(operations) / sizeof(*operations) ||
        !operations[request->type] || request->filename_len > MAX_FILENAME_BYTES)
        return -1;

    struct TextResponse response = {0};
    const struct Identity *user = beginRequest(server, client);
    if (!user)
        return -1;
    char username[sizeof(user->name)];
    strcpy(username, user->name);
    const char *error = executeRequest(server, client, user, request, &response);
    endRequest(server);

    /* No policy or handle references cross into potentially blocking output. */
    char name[2 * MAX_FILENAME_BYTES + 1] = "";
    if (request->type == REQUEST_OPEN)
        for (size_t i = 0; i < request->filename_len; i++)
            snprintf(name + 2*i, 3, "%02x", request->filename[i]);
    fprintf(stderr, "user=%s op=%s fd=%d name_hex=%s access=%s\n", username,
            operations[request->type], request->client_fd, name,
            error && !strcmp(error, "15") ? "denied" : "allowed");

    if (error)
        return sendError(client->tls, error);
    if (request->type == REQUEST_READ || request->type == REQUEST_LIST)
    {
        int result = sendText(client->tls, response.data, response.length);
        free(response.data);
        return result;
    }
    return sendOk(client->tls);
}
