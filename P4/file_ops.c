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
 * directory entry. Check the actual spelling outside the claims mutex.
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
static int handleOpen(struct Server *server, struct Client *client, char mode, int client_fd, const char *filename)
{
    if ((mode != 'R' && mode != 'W') || filename == NULL ||
        filename[0] == '\0' || strlen(filename) > MAX_FILENAME_BYTES ||
        strchr(filename, '/') != NULL || strcmp(filename, ".") == 0 ||
        strcmp(filename, "..") == 0 || findOpenFile(client, client_fd) != NULL)
        return sendError(client->tls, "01");

    int flags = O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    flags |= mode == 'R' ? O_RDONLY : O_WRONLY | O_CREAT;
    if (server->policy->per_file)
    {
        int exists = exactEntry(server->root_fd, filename);
        if (exists < 0)
            return sendError(client->tls, "10");
        if (!exists && mode == 'R')
            return sendError(client->tls, "11");
        if (!exists)
            flags |= O_EXCL;
    }

    struct OpenFile *entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
        return sendError(client->tls, "10");
    entry->filename = strdup(filename);
    if (entry->filename == NULL)
    {
        free(entry);
        return sendError(client->tls, "10");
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
    client->open_file_count++;
    server->open_file_count++;
    unlockServer(server);
    return sendOk(client->tls);

rejected:
    if (system_fd >= 0)
        close(system_fd);
    unlockServer(server);
    free(entry->filename);
    free(entry);
    return sendError(client->tls, error);
}

//Process RE
static int handleRead(struct Client *client, const struct OpenFile *file, size_t requested)
{
    //make sure file was opened for reading
    if(file->mode != 'R')
    {
        return sendError(client->tls, "01");
    }

    //handle a request for zero bytes
    if(requested == 0)
    {
        return sendText(client->tls, NULL,0);
    }

    //ensure requested count fits in ssize_t
    if(requested > MAX_TRANSFER_BYTES || requested > (size_t)SSIZE_MAX)
    {
        return sendError(client->tls, "01");
    }

    //allocate buffer for requested type
    unsigned char *buffer = malloc(requested);
    if (buffer == NULL)
    {
        return sendError(client->tls, "10");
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
        return sendError(client->tls, "10");
    }

    //sreturn exact num of bytes read
    int result = sendText(client->tls, buffer, (size_t)bytesRead);

    free(buffer);
    return result;
}

//	Process WR
static int handleWrite(struct Client *client, const struct OpenFile *file,
                       const unsigned char *data, size_t length)
{
    //confirm writing is enabled
    if(file->mode != 'W')
    {
        return sendError(client->tls, "01");
    }

    //validate data pointer
    if(length > MAX_TRANSFER_BYTES || (length > 0 && data == NULL))
    {
        return sendError(client->tls,"01");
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
            return sendError(client->tls, "10");
        }

        totalWritten += (size_t)bytesWritten;
    }

    return sendOk(client->tls);
}

//Process CL
static int handleClose(struct Server *server, struct Client *client, int client_fd)
{
    lockServer(server);

    struct OpenFile **current = &client->open_files;

    // Find matching client descriptor
    while (*current != NULL &&
           (*current)->client_fd != client_fd)
    {
        current = &(*current)->next;
    }

    if (*current == NULL)
    {
        unlockServer(server);
        return sendError(client->tls, "12");
    }

    struct OpenFile *entry = *current;

    // Remove the record from the linked list
    *current = entry->next;
    client->open_file_count--;
    server->open_file_count--;

    // Close the actual file
    int closeResult = close(entry->system_fd);

    free(entry->filename);
    free(entry);

    unlockServer(server);

    // Send response outside the critical section
    if (closeResult == -1)
    {
        return sendError(client->tls, "10");
    }

    return sendOk(client->tls);
}

//	Close files when a client disconnects
void cleanupClientFilesLocked(struct Server *server, struct Client *client)
{
    //continue while files remain open
    while(client->open_files != NULL)
    {
        //get the first open file
        struct OpenFile *file = client->open_files;

        //remove it from the list and close
        client->open_files = file->next;
        client->open_file_count--;
        server->open_file_count--;

        close(file->system_fd);

        //free the memory allocated for the file
        free(file->filename);
        free(file);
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

//Function to handle the LIST request; returns 0 on success, -1 on failure
static int handleList(struct Server *server, struct Client *client, const struct Identity *user)
{
    DIR *dir = openDirectory(server->root_fd);
    if (!dir)
        return sendError(client->tls, "10");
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

    int result;
    if (failed)
        result = sendError(client->tls, "10");
    else
        result = sendText(client->tls,(const unsigned char *)listing, listing_len);

    free(listing);
    return result;
}

//	Call the appropriate handler based on the request type
int handleRequest(struct Server *server, struct Client *client, const struct Request *request)
{
    const struct Identity *user = lookupIdentity(server->policy, client->fingerprint);
    if (!user)
        return -1;

    static const char *const operations[] = {
        [REQUEST_LIST] = "LI", [REQUEST_OPEN] = "OP", [REQUEST_READ] = "RE",
        [REQUEST_WRITE] = "WR", [REQUEST_CLOSE] = "CL"
    };
    if ((unsigned)request->type >= sizeof(operations) / sizeof(*operations) ||
        !operations[request->type])
        return -1;

    const struct OpenFile *file = NULL;
    char filename[MAX_FILENAME_BYTES + 1];
    char name[2 * MAX_FILENAME_BYTES + 1] = "";
    int allowed = 1;
    if (request->type == REQUEST_OPEN)
    {
        if (request->filename_len > MAX_FILENAME_BYTES)
            return -1;
        memcpy(filename, request->filename, request->filename_len);
        filename[request->filename_len] = '\0';
        unsigned int required = request->mode == 'W' ? PERM_WRITE : PERM_READ;
        allowed = (filePermissions(server->policy, user, filename) & required) != 0;

        /* Hex encode untrusted filename bytes so they cannot forge log lines. */
        for (size_t i = 0; i < request->filename_len; i++)
            snprintf(name + 2*i, 3, "%02x", request->filename[i]);
    }
    else if (request->type == REQUEST_READ || request->type == REQUEST_WRITE)
    {
        file = findOpenFile(client, request->client_fd);
        unsigned int required = request->type == REQUEST_WRITE ? PERM_WRITE : PERM_READ;
        if (file)
        {
            allowed = (filePermissions(server->policy, user, file->filename) & required) != 0;
            if (allowed && server->policy->per_file)
            {
                struct stat st;
                allowed = fstat(file->system_fd, &st) == 0 && st.st_nlink == 1;
            }
        }
        else
        {
            /* Preserve the reader role's unconditional denial of writes. */
            allowed = required != PERM_WRITE || user->role == WRITER;
        }
    }

    fprintf(stderr, "user=%s op=%s fd=%d name_hex=%s access=%s\n", user->name,
            operations[request->type], request->client_fd, name,
            allowed ? "allowed" : "denied");
    if (!allowed)
        return sendError(client->tls, "15");
    if (!file && (request->type == REQUEST_READ || request->type == REQUEST_WRITE))
        return sendError(client->tls, "12");

    switch (request->type)
    {
        case REQUEST_OPEN:
            return handleOpen(server, client, request->mode, request->client_fd, filename);
        case REQUEST_READ:
            return handleRead(client, file, request->count);
        case REQUEST_WRITE:
            return handleWrite(client, file, request->payload, request->count);
        case REQUEST_CLOSE:
            return handleClose(server, client, request->client_fd);
        case REQUEST_LIST:
            return handleList(server, client, user);
        default:
            return -1;
    }
}
