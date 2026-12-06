# pqhttpd (server) and pqget (client) - require OpenSSL >= 3.5, Linux.
#
#   make                                # use the system OpenSSL via pkg-config
#   make OPENSSL=/opt/openssl-3.5       # use an OpenSSL installed under a prefix
#   make asan                           # ASan + UBSan builds (*-asan)
#   make test test-client               # end-to-end tests (python3)
#   make test-proxy                     # pqproxy tests (python3)

CC      ?= cc
OPENSSL ?=

ifeq ($(OPENSSL),)
  SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
  SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
else
  SSL_LIBDIR := $(firstword $(wildcard $(OPENSSL)/lib64/libssl.so) $(wildcard $(OPENSSL)/lib/libssl.so))
  SSL_LIBDIR := $(if $(SSL_LIBDIR),$(dir $(SSL_LIBDIR)),$(OPENSSL)/lib)
  SSL_CFLAGS := -I$(OPENSSL)/include
  SSL_LIBS   := -L$(SSL_LIBDIR) -Wl,-rpath,$(SSL_LIBDIR) -lssl -lcrypto
endif

WARN    := -std=c11 -Wall -Wextra -Wformat=2 -Wformat-truncation=2 -Wshadow \
           -Wpointer-arith -Wcast-qual -Wvla -Wstrict-prototypes \
           -Wmissing-prototypes -Wimplicit-fallthrough -Wconversion \
           -Wno-sign-conversion
HARDEN  := -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
           -fstack-clash-protection -fcf-protection -fPIE
LDHARD  := -pie -Wl,-z,relro,-z,now,-z,noexecstack
SANITIZE := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
            -fno-sanitize-recover=all

CFLAGS  ?= -O2 -g
ALL_CFLAGS  = $(WARN) $(HARDEN) $(SSL_CFLAGS) $(CFLAGS)
ALL_LDFLAGS = $(LDHARD) $(LDFLAGS)

all: pqhttpd pqget

pqhttpd: pqhttpd.c
	$(CC) $(ALL_CFLAGS) -o $@ $< $(ALL_LDFLAGS) $(SSL_LIBS)

pqget: pqget.c
	$(CC) $(ALL_CFLAGS) -o $@ $< $(ALL_LDFLAGS) $(SSL_LIBS)

# Test helper: CNSA 2.0 TLS server that sends canned (malformed) responses.
mock_server: tests/mock_server.c
	$(CC) -std=c11 -Wall -Wextra -O1 -g $(SSL_CFLAGS) -o $@ $< $(SSL_LIBS)

asan: pqhttpd-asan pqget-asan mock_server-asan
pqhttpd-asan: pqhttpd.c
	$(CC) $(WARN) $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)
pqget-asan: pqget.c
	$(CC) $(WARN) $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)
mock_server-asan: tests/mock_server.c
	$(CC) -std=c11 $(SSL_CFLAGS) $(SANITIZE) -o $@ $< $(SSL_LIBS)

# End-to-end tests (need python3 and an OpenSSL >= 3.5 command-line tool).
OPENSSL_BIN ?= $(if $(OPENSSL),$(OPENSSL)/bin/openssl,openssl)
TEST_ENV    := $(if $(OPENSSL),LD_LIBRARY_PATH=$(SSL_LIBDIR),)
ASAN_ENV    := ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1

test: pqhttpd
	$(TEST_ENV) python3 tests/run_tests.py --server ./pqhttpd --openssl $(OPENSSL_BIN)
test-client: pqget pqhttpd mock_server
	$(TEST_ENV) python3 tests/run_client_tests.py --client ./pqget --server ./pqhttpd \
	    --mock ./mock_server --openssl $(OPENSSL_BIN)
test-asan: pqhttpd-asan pqget-asan mock_server-asan
	$(TEST_ENV) $(ASAN_ENV) python3 tests/run_tests.py --server ./pqhttpd-asan \
	    --openssl $(OPENSSL_BIN) --quick
	$(TEST_ENV) $(ASAN_ENV) python3 tests/run_client_tests.py --client ./pqget-asan \
	    --server ./pqhttpd-asan --mock ./mock_server-asan --openssl $(OPENSSL_BIN)

# pqproxy (the explaining TLS relay): parser unit tests, then end-to-end
# against pqhttpd/pqget.  Decryption checks need OpenSSL built with
# enable-sslkeylog; browser/video checks need Playwright and ffmpeg.
test-proxy: pqget pqhttpd
	python3 pqproxy/tests/test_unit.py
	$(TEST_ENV) python3 pqproxy/tests/run_proxy_tests.py --client ./pqget --server ./pqhttpd \
	    --openssl $(OPENSSL_BIN)

# libFuzzer harnesses (need clang with compiler-rt).
fuzz: fuzz_parser fuzz_client
fuzz_parser: tests/fuzz_parser.c pqhttpd.c
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    -DPQHTTPD_NO_MAIN $(SSL_CFLAGS) -o $@ tests/fuzz_parser.c $(SSL_LIBS)
fuzz_client: tests/fuzz_client.c pqget.c
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    -DPQGET_NO_MAIN $(SSL_CFLAGS) -o $@ tests/fuzz_client.c $(SSL_LIBS)

clean:
	rm -f pqhttpd pqget mock_server pqhttpd-asan pqget-asan mock_server-asan \
	    fuzz_parser fuzz_client

.PHONY: all asan test test-client test-asan test-proxy fuzz clean
