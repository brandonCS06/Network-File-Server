CC = gcc
CFLAGS = -Wall -Wextra -g -pthread
PYTHON ?= python3

SOURCES = nfsd.c server.c client.c protocol.c net_io.c file_ops.c
HEADERS = server.h server_internal.h client.h protocol.h net_io.h file_ops.h config.h

all: nfsd

nfsd: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $(SOURCES) -o $@ $(LDLIBS)

# Short deadlines keep timeout tests fast without changing production defaults.
nfsd_test_timeouts: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DIDLE_TIMEOUT_MS=2500 -DREQUEST_TIMEOUT_MS=800 -DRESPONSE_TIMEOUT_MS=800 $(LDFLAGS) $(SOURCES) -o $@ $(LDLIBS)

protocol_tests: protocol_tests.c protocol.c protocol.h config.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) protocol_tests.c protocol.c -o $@ $(LDLIBS)

test-protocol: protocol_tests
	./protocol_tests

test: nfsd nfsd_test_timeouts test-protocol
	$(PYTHON) single_client_tests.py ./nfsd
	$(PYTHON) concurrency_tests.py ./nfsd
	$(PYTHON) hardening_tests.py ./nfsd ./nfsd_test_timeouts

clean:
	rm -f nfsd nfsd_test_timeouts protocol_tests nfsd_asan nfsd_tsan

.PHONY: all clean test test-protocol
