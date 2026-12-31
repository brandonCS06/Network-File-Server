# CS 214 — Project IV: Network File Service

## Authors
Brandon Le

## Overview

This project implements a TCP file server written in C. The server accepts connections from multiple clients and processes requests to list, open, read, write, and close files in a specified directory. Clients communicate with the server using the pipe-delimited protocol that is in the Project 4 handout.
The implementation supports **multiple concurrent clients and multiple open files per connection**. Multiple clients may read the same file simultaneously, but writing requires exclusive access. Conflicting open requests are rejected rather than placed in a waiting queue.

Clients authenticate with mutual TLS 1.3. The server supports global reader and writer roles and optional per-file access control lists (ACLs).

## Files

The server is split by responsibility. All C modules link into one `nfsd`
executable; each header describes the interface used by other modules.

| Module | Responsibility |
| --- | --- |
| [nfsd.c](./P4/nfsd.c) | Entry point, command-line validation, and process-wide signal setup |
| [server.c](./P4/server.c) / [server.h](./P4/server.h) | Listening socket, client admission, worker lifetime, and shutdown |
| [client.c](./P4/client.c) / [client.h](./P4/client.h) | Per-client receive buffer, request deadlines, and ordered request processing |
| [protocol.c](./P4/protocol.c) / [protocol.h](./P4/protocol.h) | Frame extraction, request validation, and parsed request types |
| [net_io.c](./P4/net_io.c) / [net_io.h](./P4/net_io.h) | Monotonic deadlines, socket waits, and complete protocol responses |
| [access.c](./P4/access.c) / [access.h](./P4/access.h) | TLS setup and verified client certificate fingerprints |
| [policy.c](./P4/policy.c) / [policy.h](./P4/policy.h) | Policy parsing, identity lookup, and effective file permissions |
| [file_ops.c](./P4/file_ops.c) / [file_ops.h](./P4/file_ops.h) | Request dispatch, file operations, directory listings, and access claims |
| [server_internal.h](./P4/server_internal.h) | Shared server/client state and locking rules; internal to the implementation |
| [config.h](./P4/config.h) | Resource limits and default timeouts |

- [Makefile](./P4/Makefile) — Builds the server and test executables
- [protocol_tests.c](./P4/protocol_tests.c) — Parser tests without sockets or threads
- [single_client_tests.py](./P4/single_client_tests.py) — Single-client integration tests
- [concurrency_tests.py](./P4/concurrency_tests.py) — Concurrency and stress tests
- [hardening_tests.py](./P4/hardening_tests.py) — Confinement, resource limits, and timeout tests
- [authorization_tests.py](./P4/authorization_tests.py) — Version 2 policy and per-file access tests

### Where to start reading

1. Start with `main` in [nfsd.c](./P4/nfsd.c), which validates settings and calls `runServer`.
2. Follow `runServer` and `clientWorker` in [server.c](./P4/server.c) to see connection ownership.
3. Read `handleClient` and `processBufferedRequests` in [client.c](./P4/client.c) for the request loop.
4. Read [protocol.c](./P4/protocol.c) for message syntax, or `handleRequest` in [file_ops.c](./P4/file_ops.c) for operation behavior.
5. Refer to [net_io.c](./P4/net_io.c) for how responses and socket deadlines work.

The request path is:

```text
nfsd.c: main
  -> server.c: runServer -> clientWorker
     -> client.c: handleClient -> processBufferedRequests
        -> protocol.c: extractMessage -> parseRequest
        -> file_ops.c: handleRequest -> operation handler
           -> net_io.c: sendOk / sendError / sendText
```

The parser depends only on the C standard library and configuration limits. It
can be tested without a running server. Its parsed filename and payload pointers
borrow the receive buffer, so each request is handled before that buffer moves.
File-record details and operation helpers are private to [file_ops.c](./P4/file_ops.c).
Headers expose only the functions needed across module boundaries.

## Compilation and Execution

The server requires a C compiler, pthreads and OpenSSL 3 development headers.
On macOS, the Makefile detects Homebrew's `openssl@3` automatically.
If needed, install it with `brew install openssl@3`. On Ubuntu, install
`libssl-dev`. The integration tests also require the OpenSSL CLI.

Build and test from the repository root with these commands.

```bash
cd P4
make
make test
```

To launch the server, supply the TLS credentials and access policy described
in the [P4 README](./P4/README). Keep these files outside the served directory.

```bash
mkdir -p files
./nfsd 15000 files server.pem server.key client-ca.pem access.conf
```

The server creates a listening TCP socket on the specified port and processes incoming client connections. The directory argument determines where files are read and written.

The server continues running and accepting connections until terminated or a fatal server error occurs.

### Per-file permissions

To enable ACLs, put `version 2` on the first line of `access.conf`, prefix each existing identity line with `user `, and add one `allow` line per permitted user and filename. For example, `allow alice r report.txt` gives Alice read access to that file. See the [policy format and example](./P4/README) before migrating.

Version 2 denies access to unlisted files, filters directory listings, and excludes files with multiple hard links. Existing three-column policies keep their global role permissions. Restart the server to apply policy changes.

## Design

### Server and client structures

The implementation uses three main structures:

**Server:** Stores the listening socket, pinned directory descriptor, linked list of active clients, mutex, condition variable, active-worker count, and global open-file count. The startup function receives the port, directory path, TLS context and immutable policy.

**Client:** Stores the TLS session, verified certificate fingerprint, nonblocking socket descriptor, bounded receive buffer, receive deadline, and linked list and count of open files.

**OpenFile:** Stores the client-assigned file descriptor, actual POSIX file descriptor, filename, device/inode identity, access mode, and pointer to the next open-file record.

The Server and Client definitions are in [server_internal.h](./P4/server_internal.h).
The OpenFile definition stays private to [file_ops.c](./P4/file_ops.c).

Each client maintains its own set of open-file records. Client descriptor numbers are mapped to POSIX file descriptors returned by `open()`. The operating system maintains the current file position for each open file.

### Multithreading and concurrency

The server implements concurrency using **POSIX threads (`pthread`)**.

The main thread continuously accepts incoming connections. When a client connects, the server allocates a Client structure and creates a detached worker thread using `pthread_create()`. 

Each worker handles requests from its assigned client until the connection closes or an error occurs. This allows multiple clients to communicate with the server independently.

A shared mutex (`pthread_mutex_t`) protects access to the server's shared client and open-file state.

Each worker owns its client's receive buffer and sequential file operations.
Client-list changes, file-claim changes, and shared counters use the mutex.
`cleanupClientFilesLocked` explicitly requires the caller to hold that mutex;
`handleRequest` acquires it within handlers as needed. These contracts are
documented in [server_internal.h](./P4/server_internal.h) and [file_ops.h](./P4/file_ops.h).

During an OPEN request, the server holds the mutex while checking whether the requested file is available, opening the file, and registering the new open-file record. This prevents race conditions where two clients might otherwise obtain conflicting access.

The mutex is also used when closing files, removing client records, and checking file-access status for directory listings.

Network responses are sent outside the shared-state critical sections so a slow client does not unnecessarily block unrelated clients.

The implementation also tracks active workers with a condition variable to coordinate cleanup when the server's main loop terminates.

### File access rules

The server enforces the following restrictions:

- Multiple clients may open the same file for reading.
- A file open for writing cannot be opened again for reading or writing.
- A file open for reading cannot be opened for writing.
- When a file is closed or its client disconnects, its access claim is released.

A client may have several files open simultaneously, each using a different client descriptor.

### Network protocol handling

The server supports five operations:

- `LI` — List files in the directory
- `OP` — Open a file for reading or writing
- `RE` — Read bytes from an open file
- `WR` — Write bytes to an open file
- `CL` — Close an open file

Server responses use `OK`, `TX`, and `ER`.

The implementation uses a dynamically resized receive buffer for each client. Since TCP is a byte-stream protocol, the server does not assume each `read()` contains exactly one complete request.

The parser handles messages received in fragments, multiple messages arriving together, and messages larger than the initial 1024-byte buffer.

WRITE requests use an explicitly specified payload length, allowing binary content containing newline characters, NUL bytes, and the `|` delimiter.

Malformed messages receive `ER|01|`, and the server closes that client's connection rather than attempting to recover an uncertain message boundary.

### File operations and resource cleanup

File operations use POSIX `openat()`, `fstat()`, `ftruncate()`, `read()`, `write()`, and `close()`.

Files opened for writing are created if they do not exist. Existing files are truncated only after validating their type and checking access conflicts, including hard-link aliases.

Directory listing uses an independent `fdopendir()` stream and `fstatat(..., AT_SYMLINK_NOFOLLOW)` to identify regular files. Each listed file includes its current access status: `r`, `w`, or `-`.

When a client disconnects, the worker closes its open file descriptors, removes its shared-state record, frees allocated memory, and closes the client socket.

The implementation also ignores SIGPIPE so a disconnected peer does not terminate the entire server when a socket write fails.

### Filesystem confinement and limits

At startup, the server opens and retains the served directory. All subsequent opens and listings are relative to that descriptor, even if the directory is renamed or its old path is replaced. Filenames must be a single component: empty names, `.`, `..`, `/`, embedded NULs, and names longer than 255 bytes are rejected. The filesystem may impose a shorter name limit.

File opens use `O_NOFOLLOW` and must pass a regular-file check. Symlinks, including links pointing inside the served directory, are rejected and omitted from listings. Nonblocking opens prevent FIFOs from stalling before validation. Write opens validate the descriptor before truncating it. Reader/writer exclusion checks both filename and device/inode identity.

The directory and its contents must be administered by trusted local users. This is application-level path confinement, not a process sandbox: preexisting hard links may refer to data also named outside the directory, and privileged mount changes or local filesystem modifications are outside this boundary.

Limits are centralized in [config.h](./P4/config.h):

| Resource | Limit |
| --- | --- |
| Read/write count per request | 1 MiB (1,048,576 bytes) |
| Filename | 255 bytes |
| Decimal field | 20 characters, including leading zeros |
| Receive allocation per client | 1 MiB plus 283 bytes of framing allowance |
| Listing response body | 1 MiB |
| Active clients/workers | 64 |
| Open files per client | 32 |
| Open files across the server | 256 |

Field limits are checked even before delimiters arrive. Oversized WRITE declarations are rejected before receiving their bodies. The server processes buffered frames before reading beyond the allocation cap, preserving fragmented and pipelined requests. Larger file transfers must use multiple requests. These limits do not impose a file-size or disk-usage quota.

Malformed or oversized requests receive `ER|01|` when possible, then the connection closes. Open-file exhaustion and oversized listings receive `ER|10|`; listings are never silently truncated. Excess connections close immediately without a worker or response. Allocation and thread-start failures close the affected connection. Open-file counts and worker slots are released during cleanup.

### Network deadlines

Nonblocking client sockets use `poll()` with absolute `CLOCK_MONOTONIC` deadlines:

- Idle connection: 60 seconds while waiting for the next request.
- Request assembly: 15 seconds from its first byte received by the application. Additional bytes do not extend the deadline. Buffered pipelined tails retain their arrival deadline.
- Response transmission: 15 seconds shared by the header, body, and trailing delimiter. Partial sends do not extend it.

A timeout closes the connection and releases its file claims. A partial response is not followed by an error frame. Socket deadlines do not interrupt filesystem operations blocked on unhealthy storage. TLS uses the same nonblocking deadlines.

## Testing Strategy

Testing uses a standalone C parser suite and four Python 3 integration suites covering
single-client functionality, concurrency, hardening, and authorization. The integration scripts
exercise the executable over TCP and do not depend on its internal module layout.

All scripts use Python standard-library modules. They automatically create temporary directories and files, select a local TCP port, launch `nfsd` as a subprocess, and clean up afterward.

The server does not need to be started manually before running the tests. Run all suites with:

```bash
make test
```

Use `make test PYTHON=/path/to/python3` to choose an interpreter.

### Protocol unit tests

```bash
make test-protocol
```

[protocol_tests.c](./P4/protocol_tests.c) links only with [protocol.c](./P4/protocol.c).
It checks all five operations, every incomplete prefix of representative frames,
binary payloads containing delimiters and NUL bytes, pipelined frame boundaries,
malformed fields, integer/count limits, and maximum-length filenames. It also
checks that oversized WRITE declarations and unterminated oversized filenames
are rejected without waiting for more bytes. These tests require no TCP sockets.

### Single-client tests

Run:

```bash
python3 single_client_tests.py ./nfsd
```

The single-client suite contains 21 unittest cases covering:

- Directory listing and updates to file statuses
- Opening and closing files
- Sequential reads and end-of-file behavior
- File creation and truncation
- Multiple open files and independent read positions
- Duplicate descriptors and descriptor reuse
- Invalid file descriptors and access modes
- Missing files and malformed requests
- Multiple messages sent together
- Fragmented network messages
- Messages larger than the receive buffer
- Binary payloads containing delimiters and NUL bytes
- Leading zeros in numeric fields
- Zero-byte reads and writes
- File-access cleanup following client disconnection

These tests verify that the server correctly implements the application-level protocol and maintains consistent file state for an individual client.

### Concurrency tests

Run:

```bash
python3 concurrency_tests.py ./nfsd
```

The concurrency suite verifies:
- An idle client does not prevent another client from making progress.
- Multiple open files maintain independent positions.
- Multiple readers are allowed while writers receive exclusive access.
- Client disconnection releases open-file claims.
- Fragmented and combined messages are handled correctly.
- Binary messages and malformed requests are processed appropriately.
- Large fragmented WRITE requests are handled correctly.
- Twenty competing-writer race trials grant access to only one writer.
- A slow client does not hold the global mutex while sending data.
- The server handles 150 reader sessions using up to 24 test worker threads.
- File descriptors are released after client operations, with checks through `/proc` when available.

We ran the concurrency testing suite on ilab and it reported `ALL TESTS PASSED`.

### Hardening tests

```bash
make nfsd nfsd_test_timeouts
python3 hardening_tests.py ./nfsd ./nfsd_test_timeouts
```

The hardening tests cover authentication, reader restrictions, handshake deadlines, symlinks, FIFOs and directories, invalid and unterminated fields, hard-link exclusion before truncation, pinned-directory behavior, independent listing offsets, exact and oversized request limits, maximum-size pipelined writes, listing limits, file and connection exhaustion, slot reuse, and timeout cleanup. Complete buffered requests remain valid while earlier responses send, even if the total exceeds the request-assembly deadline.

The separate `nfsd_test_timeouts` executable uses a 2.5-second idle timeout and 0.8-second request/response timeouts. Production defaults remain 60/15/15 seconds. Tests exercise incomplete headers, incomplete WRITE bodies with continuing trickle traffic, pipelined partial tails, and responses stalled by a client that stops reading.

### Per-file authorization tests

```bash
python3 authorization_tests.py ./nfsd
```

These tests use temporary client certificates and version 2 policies. They check filtered listings, independent read and write grants, denied creation and truncation, handle reuse, exact names, hard links, and invalid policies.

## Error Handling

The implementation uses the error codes defined in the handout.

- `01` — Malformed, oversized, or improper message, including duplicate client descriptors or incorrect access modes
- `10` — General file-related error, rejected file type, open-file limit, or listing-size limit
- `11` — File not found
- `12` — File descriptor is not open
- `13` — File is open for reading and cannot be opened for writing
- `14` — File is open for writing and cannot be opened again
- `15` — Permission denied by role, file grant, or version 2 link restrictions

Errors are communicated to clients using `ER|code|`.

## Extra Notes
- The server supports single-component filenames within its pinned directory and does not implement recursive directory traversal.
- Directory listings include regular files only and do not follow symlinks.
- There is no waiting queue for conflicting file-access requests.
- Each admitted connection receives its own worker thread, up to 64 active workers. The operating system may impose lower resource limits.
- The server does not implement an interactive client interface. The provided Python test programs communicate using TLS over TCP.
