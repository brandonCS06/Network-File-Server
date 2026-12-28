#define _POSIX_C_SOURCE 200809L
#include "net_io.h"
#include "config.h"

#include <openssl/err.h>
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

/* Either direction may require the opposite poll event during TLS I/O. */
static int retryTLS(SSL *tls, int error, int64_t deadline)
{
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
        return -1;
    return waitForSocket(SSL_get_fd(tls),
                         error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline);
}

int acceptTLS(SSL *tls, int64_t deadline)
{
    while (monotonicMilliseconds() < deadline)
    {
        ERR_clear_error();
        int n = SSL_accept(tls);
        if (n == 1)
            return 0;
        if (retryTLS(tls, SSL_get_error(tls, n), deadline) < 0)
            break;
    }
    return -1;
}

int readTLS(SSL *tls, unsigned char *data, int length, int64_t deadline)
{
    /* Try first: OpenSSL may already have buffered plaintext. */
    while (monotonicMilliseconds() < deadline)
    {
        ERR_clear_error();
        int n = SSL_read(tls, data, length);
        if (n > 0)
            return n;
        int error = SSL_get_error(tls, n);
        if (error == SSL_ERROR_ZERO_RETURN)
            return 0;
        if (retryTLS(tls, error, deadline) < 0)
            break;
    }
    return -1;
}

static int writeAllUntil(SSL *tls, const void *data, size_t length, int64_t deadline)
{
    const unsigned char *ptr = data;
    while (length)
    {
        if (monotonicMilliseconds() >= deadline)
            return -1;
        ERR_clear_error();
        size_t written;
        int result = SSL_write_ex(tls, ptr, length, &written);
        if (result == 1)
        {
            ptr += written;
            length -= written;
        }
        else if (retryTLS(tls, SSL_get_error(tls, result), deadline) < 0)
            return -1;
    }
    return 0;
}

static int writeAll(SSL *tls, const void *data, size_t length)
{
    return writeAllUntil(tls, data, length,
                         monotonicMilliseconds() + RESPONSE_TIMEOUT_MS);
}

// Function to send an "OK" response to the client; returns 0 on success, -1 on failure
int sendOk(SSL *tls)
{
    const char *ok_message = "OK|";
    return writeAll(tls, ok_message, strlen(ok_message));
}

// Function to send an error response to the client; returns 0 on success, -1 on failure
int sendError(SSL *tls, const char *error_code)
{
    char error_message[16];
    snprintf(error_message, sizeof(error_message), "ER|%s|", error_code);
    return writeAll(tls, error_message, strlen(error_message));
}

// Function to send a text response to the client; returns 0 on success, -1 on failure
int sendText(SSL *tls, const unsigned char *data, size_t length)
{
    char header[64];
    int64_t deadline = monotonicMilliseconds() + RESPONSE_TIMEOUT_MS;

    int n = snprintf(header, sizeof(header), "TX|%zu|", length);

    if(n < 0 || (size_t)n >= sizeof(header))
    {
        return -1;
    }

    if (writeAllUntil(tls, header, (size_t)n, deadline) < 0) {
        return -1;
    }

    if (writeAllUntil(tls, data, length, deadline) < 0) {
        return -1;
    }

    return writeAllUntil(tls, "|", 1, deadline);
}
