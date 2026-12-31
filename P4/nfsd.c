#define _POSIX_C_SOURCE 200809L
#include "server.h"
#include "access.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Program entry point: command-line validation and process-wide setup. */

/* Validate command-line settings before starting the server. */
static int parseArguments(int argc, char *argv[], unsigned short *port,
                          const char **directory)
{
    if(argc != 7)
    {
        fprintf(stderr, "Usage: %s <port> <directory> <server-cert> <server-key> <client-ca> <policy>\n", argv[0]);
        return -1;
    }

    // Convert the port number from string to integer
    errno = 0;
    char *endptr;
    long portNumber = strtol(argv[1], &endptr, 10);

    // Validate the port number
    if (errno == ERANGE || endptr == argv[1] || *endptr != '\0' || portNumber < 1 || portNumber > 65535)
    {
        fprintf(stderr, "Invalid port number: %s\n", argv[1]);
        return -1;
    }

    *port = (unsigned short)portNumber;

    // Validate that the directory exists.
    struct stat st;
    if(stat(argv[2], &st) != 0)
    {
        perror("stat");
        return -1;
    }
    if(!S_ISDIR(st.st_mode))
    {
        fprintf(stderr, "Directory not found: %s\n", argv[2]);
        return -1;
    }

    // The directory path remains valid for the lifetime of main.
    *directory = argv[2];
    return 0;

}

int main(int argc, char *argv[])
{
    unsigned short port;
    const char *directory;
    if (parseArguments(argc, argv, &port, &directory) < 0)
        return EXIT_FAILURE;

    /* A disconnected peer should produce EPIPE, not terminate nfsd. */
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
    {
        perror("signal");
        return EXIT_FAILURE;
    }

    /* All threads inherit the mask. Only the reload thread consumes SIGHUP. */
    sigset_t reload;
    sigemptyset(&reload);
    sigaddset(&reload, SIGHUP);
    int err = pthread_sigmask(SIG_BLOCK, &reload, NULL);
    if (err || signal(SIGHUP, SIG_DFL) == SIG_ERR)
    {
        fprintf(stderr, "SIGHUP setup: %s\n", strerror(err ? err : errno));
        return EXIT_FAILURE;
    }

    SSL_CTX *ctx = createServerTLS(argv[3], argv[4], argv[5]);
    if (!ctx)
        return EXIT_FAILURE;
    int result = runServer(port, directory, ctx, argv[6]);
    SSL_CTX_free(ctx);
    return result;
}
