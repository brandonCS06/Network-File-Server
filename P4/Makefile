CC = gcc
CFLAGS = -Wall -Wextra -g -pthread
PYTHON ?= python3

ifeq ($(shell uname -s),Darwin)
# macOS hides O_NOFOLLOW when only POSIX interfaces are requested.
CPPFLAGS += -D_DARWIN_C_SOURCE
OPENSSL_PREFIX := $(shell brew --prefix openssl@3 2>/dev/null)
endif

ifneq ($(OPENSSL_PREFIX),)
CPPFLAGS += -I"$(OPENSSL_PREFIX)/include"
LDFLAGS += -L"$(OPENSSL_PREFIX)/lib"
test: export PATH := $(OPENSSL_PREFIX)/bin:$(PATH)
endif

LDLIBS += -lssl -lcrypto
SOURCES = access.c policy.c nfsd.c server.c client.c protocol.c net_io.c file_ops.c
HEADERS = access.h policy.h server.h server_internal.h client.h protocol.h net_io.h file_ops.h config.h

all: nfsd

nfsd: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $(SOURCES) -o $@ $(LDLIBS)

# Short deadlines keep timeout tests fast without changing production defaults.
nfsd_test_timeouts: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DHANDSHAKE_TIMEOUT_MS=800 -DIDLE_TIMEOUT_MS=2500 -DREQUEST_TIMEOUT_MS=800 -DRESPONSE_TIMEOUT_MS=800 $(LDFLAGS) $(SOURCES) -o $@ $(LDLIBS)

protocol_tests: protocol_tests.c protocol.c protocol.h config.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) protocol_tests.c protocol.c -o $@ $(LDLIBS)

test-protocol: protocol_tests
	./protocol_tests

test: nfsd nfsd_test_timeouts test-protocol
	$(PYTHON) single_client_tests.py ./nfsd
	$(PYTHON) concurrency_tests.py ./nfsd
	$(PYTHON) hardening_tests.py ./nfsd ./nfsd_test_timeouts
	$(PYTHON) authorization_tests.py ./nfsd
	$(PYTHON) revocation_tests.py ./nfsd

clean:
	rm -f nfsd nfsd_test_timeouts protocol_tests nfsd_asan nfsd_tsan

.PHONY: all clean test test-protocol
