#define _POSIX_C_SOURCE 200809L
#include "client.h"
#include "server_internal.h"
#include "config.h"
#include "file_ops.h"
#include "net_io.h"
#include "protocol.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Each worker owns this receive buffer and processes its requests in order. */

// Function to append received bytes to the client's buffer
static int appendReceivedBytes(struct Client *client, const unsigned char *data, size_t length)
{
    // Validate input parameters
    if (client == NULL || (data == NULL && length > 0))
    {
        return -1;
    }

    // Check for zero length
    if (length == 0)
    {
        return 0;
    }

    // Check for potential overflow when calculating the required buffer size
    if (length > SIZE_MAX - client->recv_len)
    {
        return -1;
    }

    // Calculate the required buffer size
    size_t required = client->recv_len + length;
    if (required > MAX_FRAME_BYTES)
        return -1;

    if (required > client->recv_capacity)
    {
        // Calculate the new capacity, doubling until it meets the required size
        size_t new_capacity = client->recv_capacity == 0 ? 1024 : client->recv_capacity;

        while (new_capacity < required)
        {
            if (new_capacity > MAX_FRAME_BYTES / 2)
            {
                new_capacity = MAX_FRAME_BYTES;
                break;
            }

            new_capacity *= 2;
        }

        unsigned char *temp = realloc(client->recv_buffer,new_capacity);

        if (temp == NULL)
        {
            return -1;
        }

        client->recv_buffer = temp;
        client->recv_capacity = new_capacity;
    }

    memcpy(client->recv_buffer + client->recv_len,data,length);

    client->recv_len += length;

    return 0;

}

// Function to process buffered requests from the client; returns 0 on success, -1 on failure
static int processBufferedRequests(struct Server *server, struct Client *client)
{

    while(client->recv_len > 0)
    {
        size_t message_length;
        enum FrameStatus status = extractMessage(client->recv_buffer, client->recv_len, &message_length);

        if (status == FRAME_MORE)
        {
            if (monotonicMilliseconds() >= client->receive_deadline)
                return -1;
            return 0;
        }
        else if (status == FRAME_BAD)
        {
            (void)sendError(client->socket_fd, "01");
            return -1; // Close the connection
        }

        struct Request request;
        int result;

        if(parseRequest(client->recv_buffer, message_length, &request) < 0)
        {
            (void)sendError(client->socket_fd, "01");
            return -1; // Close the connection
        }
        else
        {
            /* Complete pipelined frames do not expire while earlier responses send. */
            result = handleRequest(server, client, &request);
        }

        if(result < 0)
        {
            return -1; // Close the connection
        }

        size_t remaining = client->recv_len - message_length;

        memmove(client->recv_buffer, client->recv_buffer + message_length, remaining);
        client->recv_len = remaining;
        client->receive_deadline = remaining > 0
            ? client->last_receive_time + REQUEST_TIMEOUT_MS
            : monotonicMilliseconds() + IDLE_TIMEOUT_MS;
    }
    return 0;
}

// Function to handle client communication
int handleClient(struct Server *server, struct Client *client)
{
    unsigned char buffer[1024];

    // Loop to read from the client
    while(1)
    {
        if (waitForSocket(client->socket_fd, POLLIN, client->receive_deadline) < 0)
            return -1;
        size_t room = MAX_FRAME_BYTES - client->recv_len;
        if (room == 0)
            return -1;
        size_t amount = room < sizeof(buffer) ? room : sizeof(buffer);
        ssize_t bytesRead = recv(client->socket_fd, buffer, amount, 0);

        // Check for errors in read
        if(bytesRead == 0)
        {
            printf("Client disconnected\n");
            return 0;
        }

        if(bytesRead < 0)
        {
            if(errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            {
                continue;
            }
            perror("read");
            return -1;
        }

        client->last_receive_time = monotonicMilliseconds();
        if (client->last_receive_time >= client->receive_deadline)
            return -1;
        if (client->recv_len == 0)
            client->receive_deadline = client->last_receive_time + REQUEST_TIMEOUT_MS;

       // Append the received bytes to the client's buffer
        if(appendReceivedBytes(client, buffer, (size_t)bytesRead) < 0)
        {
            return -1;
        }

        if(processBufferedRequests(server,client) < 0)
        {
            return -1;
        }

    }

}

// Function to clean up client resources
void cleanupClient(struct Client *client)
{
    if (client->socket_fd >= 0) {
        close(client->socket_fd);
        client->socket_fd = -1;
    }

    free(client->recv_buffer);

    client->recv_buffer = NULL;
    client->recv_len = 0;
    client->recv_capacity = 0;
}
