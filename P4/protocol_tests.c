#include "protocol.h"
#include "config.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Checks stay enabled even when the server is built with NDEBUG. */
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

static struct Request parseFrame(const unsigned char *bytes, size_t length,
                                enum RequestType type)
{
    size_t frame_length = 0;
    struct Request request;
    CHECK(extractMessage(bytes, length, &frame_length) == FRAME_READY);
    CHECK(frame_length == length);
    CHECK(parseRequest(bytes, frame_length, &request) == 0);
    CHECK(request.type == type);
    return request;
}

static void testOperations(void)
{
    parseFrame((const unsigned char *)"LI|", 3, REQUEST_LIST);

    const unsigned char open[] = "OP|R|001|sample.txt|";
    struct Request request = parseFrame(open, sizeof(open) - 1, REQUEST_OPEN);
    CHECK(request.mode == 'R' && request.client_fd == 1);
    CHECK(request.filename_len == strlen("sample.txt"));
    CHECK(memcmp(request.filename, "sample.txt", request.filename_len) == 0);

    const unsigned char read[] = "RE|1|002|";
    request = parseFrame(read, sizeof(read) - 1, REQUEST_READ);
    CHECK(request.client_fd == 1 && request.count == 2);

    const unsigned char write[] = "WR|2|0||";
    request = parseFrame(write, sizeof(write) - 1, REQUEST_WRITE);
    CHECK(request.client_fd == 2 && request.count == 0);

    const unsigned char close[] = "CL|2|";
    request = parseFrame(close, sizeof(close) - 1, REQUEST_CLOSE);
    CHECK(request.client_fd == 2);
}

static void testFragmentedFrames(void)
{
    const unsigned char binary[] = "WR|2|4|a|\0b|";
    const struct {
        const unsigned char *bytes;
        size_t length;
    } frames[] = {
        {(const unsigned char *)"LI|", 3},
        {(const unsigned char *)"OP|W|1|x|", 9},
        {(const unsigned char *)"RE|1|20|", 8},
        {(const unsigned char *)"CL|1|", 5},
        {binary, sizeof(binary) - 1},
    };

    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++)
    {
        size_t frame_length = 0;
        for (size_t received = 0; received < frames[i].length; received++)
            CHECK(extractMessage(frames[i].bytes, received, &frame_length) == FRAME_MORE);
        CHECK(extractMessage(frames[i].bytes, frames[i].length, &frame_length) == FRAME_READY);
        CHECK(frame_length == frames[i].length);
    }
}

static void testBinaryPipeline(void)
{
    const unsigned char pipeline[] = "WR|2|4|a|\0b|LI|";
    const unsigned char payload[] = {'a', '|', '\0', 'b'};
    size_t frame_length = 0;
    struct Request request;

    CHECK(extractMessage(pipeline, sizeof(pipeline) - 1, &frame_length) == FRAME_READY);
    CHECK(frame_length == sizeof(pipeline) - 1 - 3);
    CHECK(parseRequest(pipeline, frame_length, &request) == 0);
    CHECK(request.type == REQUEST_WRITE && request.count == sizeof(payload));
    CHECK(request.payload == pipeline + 7);
    CHECK(memcmp(request.payload, payload, sizeof(payload)) == 0);
    parseFrame(pipeline + frame_length, 3, REQUEST_LIST);
}

static void testMalformedFrames(void)
{
    const char *invalid[] = {
        "XX|", "LIx", "OP|X|1|x|", "OP|R||x|", "OP|R|1||",
        "OP|R|1|.|", "OP|R|1|..|", "OP|R|1|a/b|", "OP|RR|1|x|",
        "RE|-1|1|", "RE|1|x|", "CL||", "WR|1|x|", "WR|1|2|abx",
        "RE|000000000000000000001|1|",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
    {
        size_t frame_length = 0;
        struct Request request;
        const unsigned char *bytes = (const unsigned char *)invalid[i];
        enum FrameStatus status = extractMessage(bytes, strlen(invalid[i]), &frame_length);
        CHECK(status == FRAME_BAD ||
              (status == FRAME_READY && parseRequest(bytes, frame_length, &request) < 0));
    }

    const unsigned char nul_name[] = "OP|R|1|a\0b|";
    struct Request request;
    CHECK(parseRequest(nul_name, sizeof(nul_name) - 1, &request) < 0);
}

static void testLimits(void)
{
    unsigned char buffer[MAX_FILENAME_BYTES + 64];
    int length = snprintf((char *)buffer, sizeof(buffer), "RE|%d|%zu|",
                          INT_MAX, MAX_TRANSFER_BYTES);
    CHECK(length > 0 && (size_t)length < sizeof(buffer));
    struct Request request = parseFrame(buffer, (size_t)length, REQUEST_READ);
    CHECK(request.client_fd == INT_MAX && request.count == MAX_TRANSFER_BYTES);

    length = snprintf((char *)buffer, sizeof(buffer), "RE|%llu|1|",
                      (unsigned long long)INT_MAX + 1);
    CHECK(length > 0 && (size_t)length < sizeof(buffer));
    CHECK(parseRequest(buffer, (size_t)length, &request) < 0);

    length = snprintf((char *)buffer, sizeof(buffer), "RE|1|%zu|", MAX_TRANSFER_BYTES + 1);
    CHECK(length > 0 && (size_t)length < sizeof(buffer));
    CHECK(parseRequest(buffer, (size_t)length, &request) < 0);

    /* Reject an oversized WRITE immediately, without waiting for a body. */
    length = snprintf((char *)buffer, sizeof(buffer), "WR|1|%zu|", MAX_TRANSFER_BYTES + 1);
    CHECK(length > 0 && (size_t)length < sizeof(buffer));
    size_t frame_length = 0;
    CHECK(extractMessage(buffer, (size_t)length, &frame_length) == FRAME_BAD);

    memcpy(buffer, "OP|R|1|", 7);
    memset(buffer + 7, 'x', MAX_FILENAME_BYTES);
    buffer[7 + MAX_FILENAME_BYTES] = '|';
    request = parseFrame(buffer, 8 + MAX_FILENAME_BYTES, REQUEST_OPEN);
    CHECK(request.filename_len == MAX_FILENAME_BYTES);

    /* Enforce the filename limit even before its delimiter arrives. */
    buffer[7 + MAX_FILENAME_BYTES] = 'x';
    CHECK(extractMessage(buffer, 8 + MAX_FILENAME_BYTES, &frame_length) == FRAME_BAD);
}

int main(void)
{
    testOperations();
    testFragmentedFrames();
    testBinaryPipeline();
    testMalformedFrames();
    testLimits();
    puts("PASS protocol: operations, fragmentation, binary pipelines, malformed frames, limits");
    return EXIT_SUCCESS;
}
