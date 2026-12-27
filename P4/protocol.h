#ifndef NFSD_PROTOCOL_H
#define NFSD_PROTOCOL_H

#include <stddef.h>

enum RequestType {
    REQUEST_LIST,
    REQUEST_OPEN,
    REQUEST_READ,
    REQUEST_WRITE,
    REQUEST_CLOSE
};

// Define the frame status for handling incoming data frames
enum FrameStatus {
    FRAME_MORE,
    FRAME_READY,
    FRAME_BAD
};

// Define the request structure for handling client requests
struct Request {
    enum RequestType type;
    char mode;
    int client_fd;
    size_t count;

    const unsigned char *filename;
    size_t filename_len;

    const unsigned char *payload;
};

/*
 * Request filename/payload pointers borrow storage from the input buffer.
 * Consume the request before moving, modifying, or freeing that buffer.
 *
 * extractMessage checks framing and field-size limits. On FRAME_READY,
 * message_length is the first frame's size; trailing pipelined bytes remain.
 * On FRAME_MORE, retain the bytes and append more; FRAME_BAD is fatal.
 */
enum FrameStatus extractMessage(const unsigned char *buffer, size_t available,
                                size_t *message_length);

/* Parse one complete frame from extractMessage; returns 0 or -1. */
int parseRequest(const unsigned char *message, size_t message_length,
                 struct Request *request);

#endif
