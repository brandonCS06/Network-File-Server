#define _POSIX_C_SOURCE 200809L
#include "net_io.h"
#include "config.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

/* Nonblocking socket waits and complete responses with absolute deadlines. */

int64_t monotonicMilliseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        abort();
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Retry interrupted waits without extending the absolute deadline. */
int waitForSocket(int fd, short events, int64_t deadline)
{
    for (;;)
    {
        int64_t remaining = deadline - monotonicMilliseconds();
        if (remaining <= 0)
        {
            errno = ETIMEDOUT;
            return -1;
        }
        struct pollfd pfd = {.fd = fd, .events = events};
        int result = poll(&pfd, 1, remaining > INT_MAX ? INT_MAX : (int)remaining);
        if (result < 0 && errno == EINTR)
            continue;
        if (result < 0)
            return -1;
        if (result == 0)
            continue;
        if (pfd.revents & POLLNVAL)
        {
            errno = EBADF;
            return -1;
        }
        /* Let recv/send report EOF or the socket error on HUP/ERR. */
        if (pfd.revents & (events | POLLHUP | POLLERR))
            return 0;
    }
}

// Function to write all bytes to a socket; returns 0 on success, -1 on failure
static int writeAllUntil(int socket_fd, const void *data, size_t length, int64_t deadline)
{
    const unsigned char *ptr = (const unsigned char *)data;
    size_t total_written = 0;

    while (total_written < length)
    {
        if (waitForSocket(socket_fd, POLLOUT, deadline) < 0)
            return -1;
        ssize_t bytes_written = send(socket_fd, ptr + total_written, length - total_written, 0);

        if (bytes_written < 0)
        {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            {
                continue; // Interrupted by signal, retry
            }
            return -1; // Write error
        }

        if (bytes_written == 0)
        {
            return -1; // Connection closed
        }

        total_written += (size_t)bytes_written;
    }

    return 0;
}

static int writeAll(int socket_fd, const void *data, size_t length)
{
    return writeAllUntil(socket_fd, data, length,
                         monotonicMilliseconds() + RESPONSE_TIMEOUT_MS);
}

// Function to send an "OK" response to the client; returns 0 on success, -1 on failure
int sendOk(int socket_fd)
{
    const char *ok_message = "OK|";
    return writeAll(socket_fd, ok_message, strlen(ok_message));
}

// Function to send an error response to the client; returns 0 on success, -1 on failure
int sendError(int socket_fd, const char *error_code)
{
    char error_message[16];
    snprintf(error_message, sizeof(error_message), "ER|%s|", error_code);
    return writeAll(socket_fd, error_message, strlen(error_message));
}

// Function to send a text response to the client; returns 0 on success, -1 on failure
int sendText(int socket_fd, const unsigned char *data, size_t length)
{
    char header[64];
    int64_t deadline = monotonicMilliseconds() + RESPONSE_TIMEOUT_MS;

    int n = snprintf(header, sizeof(header), "TX|%zu|", length);

    if(n < 0 || (size_t)n >= sizeof(header))
    {
        return -1;
    }

    if (writeAllUntil(socket_fd, header, (size_t)n, deadline) < 0) {
        return -1;
    }

    if (writeAllUntil(socket_fd, data, length, deadline) < 0) {
        return -1;
    }

    return writeAllUntil(socket_fd, "|", 1, deadline);
}
