#include "protocol.h"
#include "config.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

/* Pure byte parsing: no sockets, filesystem access, or server state. */

// Function to parse a decimal field from the received bytes; returns 0 on success, -1 on failure
static int parseDecimalField(const unsigned char *bytes, size_t length, size_t maximum, size_t *result)
{
    if(length == 0)
    {
        return -1; // Empty field is invalid
    }

    size_t value = 0;
    for(size_t i = 0; i < length; i++)
    {
        if(bytes[i] < '0' || bytes[i] > '9')
        {
            return -1; // Non-digit character found
        }

        size_t digit = bytes[i] - '0';
        if(value > maximum / 10 || (value == maximum / 10 && digit > maximum % 10))
        {
            return -1; // Overflow
        }

        value = value * 10 + digit;

    }

    *result = value;
    return 0;
}

//distinguish between receiving some bytes of a message, receiving a complete message, and receiving a malformed message
enum FrameStatus extractMessage(const unsigned char *buffer, size_t available, size_t *message_length)
{
    //For ordinary fields, search for the next | using memchr() within the available buffer length.
    //For malformed messages, send ER|01| and close the connection rather than guessing where to resume parsing.
    if (buffer == NULL || message_length == NULL)
    {
        return FRAME_BAD;
    }

    if (available < 3)
    {
        return FRAME_MORE;
    }

    if (buffer[2] != '|')
    {
        return FRAME_BAD;
    }

    if (memcmp(buffer, "LI|", 3) == 0)
    {
        *message_length = 3;
        return FRAME_READY;
    }

    int field_count = 0;
    int is_write = 0;

    if (memcmp(buffer, "OP|", 3) == 0)
    {
        field_count = 3;
    }
    else if (memcmp(buffer, "RE|", 3) == 0)
    {
        field_count = 2;
    }
    else if (memcmp(buffer, "CL|", 3) == 0)
    {
        field_count = 1;
    }
    else if (memcmp(buffer, "WR|", 3) == 0)
    {
        field_count = 2;
        is_write = 1;
    }
    else
    {
        return FRAME_BAD;
    }

    size_t pos = 3;
    size_t payload_length = 0;

    // Find all ordinary fields
    for (int i = 0; i < field_count; i++)
    {

        const unsigned char *end = memchr( buffer + pos,'|', available - pos);

        size_t field_limit = MAX_NUMBER_BYTES;
        if (memcmp(buffer, "OP|", 3) == 0)
            field_limit = i == 0 ? 1 : (i == 2 ? MAX_FILENAME_BYTES : MAX_NUMBER_BYTES);
        size_t seen = end == NULL ? available - pos : (size_t)(end - (buffer + pos));
        if (seen > field_limit)
            return FRAME_BAD;

        if (end == NULL)
        {
            return FRAME_MORE;
        }

        size_t field_len =(size_t)(end - (buffer + pos));

        // WR's second field specifies payload length
        if (is_write && i == 1)
        {
            if (parseDecimalField( buffer + pos, field_len, MAX_TRANSFER_BYTES,&payload_length) < 0)
            {
                return FRAME_BAD;
            }
        }

        pos = (size_t)(end - buffer) + 1;
    }

    // WR has a length-prefixed binary payload
    if (is_write)
    {

        if (pos == SIZE_MAX ||payload_length > SIZE_MAX - pos - 1)
        {
            return FRAME_BAD;
        }

        size_t needed = pos + payload_length + 1;

        if (available < needed) {
            return FRAME_MORE;
        }

        if (buffer[needed - 1] != '|') {
            return FRAME_BAD;
        }

        pos = needed;
    }

    *message_length = pos;
    return FRAME_READY;
}

//helper function for parseRequest
static int nextField(const unsigned char *message,size_t message_length,size_t *pos,const unsigned char **field, size_t *field_length)
{
    if (*pos >= message_length)
    {
        return -1;
    }

    const unsigned char *end = memchr(message + *pos,'|',message_length - *pos);

    if (end == NULL)
    {
        return -1;
    }

    *field = message + *pos;
    *field_length = end - *field;
    *pos += *field_length + 1;

    return 0;
}

// Function to parse a request message and populate the Request structure; return 0 on success, -1 on failure
int parseRequest(const unsigned char *message, size_t message_length, struct Request *request)
{
    if (message == NULL || request == NULL || message_length < 3 || message[2] != '|')
    {
        return -1;
    }

    struct Request parsed = {0};
    size_t pos = 3;

    const unsigned char *field;
    size_t field_length;
    size_t number;

    // LI: List files
    if (memcmp(message, "LI|", 3) == 0)
    {
        if (message_length != 3)
        {
            return -1;
        }

        parsed.type = REQUEST_LIST;
    }

    // OP: Open file
    else if (memcmp(message, "OP|", 3) == 0)
    {

        parsed.type = REQUEST_OPEN;

        // Read mode
        if (nextField(message, message_length, &pos,&field, &field_length) < 0)
        {
            return -1;
        }

        if (field_length != 1 ||(field[0] != 'R' && field[0] != 'W'))
        {
            return -1;
        }

        parsed.mode = field[0];

        // Read client descriptor
        if (nextField(message, message_length, &pos,&field, &field_length) < 0)
        {
            return -1;
        }

        if (parseDecimalField(field, field_length,INT_MAX, &number) < 0)
        {
            return -1;
        }

        parsed.client_fd = (int)number;

        // Read filename
        if (nextField(message, message_length, &pos, &field, &field_length) < 0)
        {
            return -1;
        }

        if (field_length == 0 || field_length > MAX_FILENAME_BYTES ||
            (field_length == 1 && field[0] == '.') ||
            (field_length == 2 && memcmp(field, "..", 2) == 0) ||
            pos != message_length || memchr(field, '\0', field_length) != NULL || memchr(field, '/', field_length) != NULL)
        {
            return -1;
        }

        parsed.filename = field;
        parsed.filename_len = field_length;
    }

    // RE: Read file
    else if (memcmp(message, "RE|", 3) == 0)
    {

        parsed.type = REQUEST_READ;

        // Read client descriptor
        if (nextField(message, message_length, &pos, &field, &field_length) < 0)
        {
            return -1;
        }

        if (parseDecimalField(field, field_length,INT_MAX, &number) < 0)
        {
            return -1;
        }

        parsed.client_fd = (int)number;

        // Read requested byte count
        if (nextField(message, message_length, &pos, &field, &field_length) < 0)
        {
            return -1;
        }

        if (parseDecimalField(field, field_length,MAX_TRANSFER_BYTES, &number) < 0)
        {
            return -1;
        }

        parsed.count = number;

        if (pos != message_length)
        {
            return -1;
        }
    }

    // WR: Write file
    else if (memcmp(message, "WR|", 3) == 0)
    {

        parsed.type = REQUEST_WRITE;

        // Read client descriptor
        if (nextField(message, message_length, &pos,&field, &field_length) < 0)
        {
            return -1;
        }

        if (parseDecimalField(field, field_length,INT_MAX, &number) < 0)
        {
            return -1;
        }

        parsed.client_fd = (int)number;

        // Read payload length
        if (nextField(message, message_length, &pos,&field, &field_length) < 0)
        {
            return -1;
        }

        if (parseDecimalField(field, field_length,MAX_TRANSFER_BYTES, &number) < 0)
        {
            return -1;
        }

        parsed.count = number;

        // Verify payload length and final delimiter
        if (pos >= message_length || parsed.count != message_length - pos - 1)
        {
            return -1;
        }

        parsed.payload = message + pos;

        if (message[pos + parsed.count] != '|')
        {
            return -1;
        }
    }

    // CL: Close file
    else if (memcmp(message, "CL|", 3) == 0)
    {

        parsed.type = REQUEST_CLOSE;

        // Read client descriptor
        if (nextField(message, message_length, &pos, &field, &field_length) < 0)
        {
            return -1;
        }

        if (parseDecimalField(field, field_length, INT_MAX, &number) < 0)
        {
            return -1;
        }

        parsed.client_fd = (int)number;

        if (pos != message_length)
        {
            return -1;
        }
    }

    // Unknown operation
    else
    {
        return -1;
    }

    *request = parsed;
    return 0;
}
